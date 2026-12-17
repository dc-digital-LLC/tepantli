# pqc-scan — escáner de criptografía vieja

Encuentra en tu código la criptografía que una computadora cuántica puede romper
(RSA, curvas elípticas, DH, DSA), la que ya está rota hoy (SHA-1, MD5, llaves
cortas, TLS 1.0/1.1, SSLv3) y te dice **qué pasa y cómo arreglarlo**, en español
y en inglés. También marca en verde lo que ya es postcuántico (ML-KEM, ML-DSA,
SLH-DSA, X25519MLKEM768, liboqs).

Solo lee archivos. No cambia nada y **no manda tu código ni tus resultados a
ningún lado**: todo corre en tu computadora o en tu propio CI.

## Tu código nunca sale de tu computadora

- **Corre donde tú decides:** en tu computadora o en tu propio servidor/CI. Tu código no se sube a nuestros servidores ni se manda a ninguna IA de afuera, salvo que tú lo actives.
- **Cero internet por defecto:** `pqc-scan codigo`, `imagen`, `historial`, `panel` y `resumen` no se conectan a nada. La única excepción es `pqc-scan red` (y `dominio`), y solo se conectan a los servidores que tú escribes.
- **Sin estadísticas escondidas:** hoy no hay estadísticas de uso. Si algún día las hay, vendrán apagadas, serán anónimas y solo tú las podrás prender.
- **A la app de paga, solo el resumen:** si tu empresa conecta su cuenta, solo sale el resumen (qué algoritmo, archivo, línea y nivel de riesgo). **Nunca el código.**
- **Con tu IA (conector MCP), solo lo que pides:** `pqc-scan mcp` corre en tu computadora, sin red, solo dentro de la carpeta que le indicas, y por defecto le pasa a tu IA el resumen **sin el texto del código** (solo lo manda si la IA lo pide con `incluir_fragmento=true`). Detalles en [`tepantli/mcp/LEEME.md`](tepantli/mcp/LEEME.md).
- **Puedes comprobarlo:** el código del escáner es abierto, y la prueba `tests/test_privacidad.py` falla si alguien mete una conexión a internet donde no debe.

## Instalar

Requiere Python 3.10 o más nuevo.

```bash
pip install ./escaner          # desde la raíz de este repositorio
```

Sin instalar: `python3 escaner/hacer_pyz.py -o pqc-scan.pyz` arma un solo archivo (solo biblioteca estándar) y después `python3 pqc-scan.pyz codigo .` funciona igual; también el conector (`python3 pqc-scan.pyz mcp --raiz . --solo-lectura`). No trae `cryptography` (si falta, el mensaje te dice `pip install cryptography`). Lo armas tú; no se publica ni hay dirección de descarga. Detalle en [LEEME-instalar.md](LEEME-instalar.md).

## Usar

```bash
pqc-scan codigo .                          # revisa toda la carpeta
pqc-scan codigo . --diff origin/main       # solo las líneas nuevas contra main (para PRs)
pqc-scan codigo . --json pqc.json          # guarda el resultado en JSON
pqc-scan codigo . --cbom cbom.json         # inventario CBOM (CycloneDX 1.7; --version-cbom 1.6 si tu herramienta aún no lee 1.7)
pqc-scan codigo . --falla-en amarillo      # que también falle con amarillos
pqc-scan codigo . --excluir 'pruebas/**'   # ignora rutas (también lee .pqcignore)
pqc-scan codigo . --max-kb 10240        # tope por archivo (por defecto 2048 KB, el mismo para todo: código, JSON, SBOM, cuadernos, almacenes). Los saltados salen como aviso verde PQC-INFO-TAMANO; antes los cuadernos Jupyter aceptaban 50 MB y los almacenes 8 MB
```

Una imagen de contenedor ya construida (salida de `docker save` o diseño OCI en tar), sin Docker, sin red y sin ejecutar nada:

```bash
pqc-scan imagen mi-app.tar                 # aplica las capas en orden (respeta los archivos borrados con .wh.) y usa las mismas reglas que `codigo`
pqc-scan imagen mi-app.tar --json pqc.json # los hallazgos llevan la ruta dentro de la imagen (mi-app.tar:/etc/nginx/nginx.conf), nunca el contenido de una llave
```

Lo que no revisa (rutas con `..`, enlaces, capas zstd, topes `--max-kb`, `--max-mb-total` y `--max-archivos`) sale como aviso verde `PQC-INFO-IMAGEN`, solo con nombres.

Revisión rápida desde afuera, solo con el dominio (solo dominios tuyos o con permiso):

```bash
pqc-scan dominio ejemplo.com               # semáforo + 3-5 líneas en palabras sencillas
pqc-scan dominio ejemplo.com --idioma en --json
```

Hace 2 conexiones al dominio que escribes y nada más; no manda resultados a ningún lado. Con banderas opcionales hace un poco más, siempre al dominio que escribes:

```bash
pqc-scan dominio ejemplo.com --dns         # algoritmos DNSSEC (consultas UDP a un resolvedor)
pqc-scan dominio ejemplo.com --web         # una sola petición HEAD / por HTTPS (HSTS, HTTP/3); sin cookies
pqc-scan dominio ejemplo.com --correo      # MX, MTA-STS, TLS-RPT y STARTTLS de hasta 3 servidores (solo EHLO y STARTTLS)
pqc-scan red --starttls rdp HOST           # RDP (3389): solo la petición X.224 que pide TLS; FTP: --starttls ftp HOST (solo AUTH TLS); FTPS implícito: HOST:990
pqc-scan arreglar servicios postgresql.conf   # PostgreSQL, Redis, Postfix, Dovecot o MariaDB: diff; --copia, --aplicar, --deshacer
pqc-scan red --lista servidores.csv --reanudar .pqc/red-lista   # sigue donde se quedó; avance privado (0600) sin llaves
pqc-scan red --lista servidores.csv --permitidos mios.txt   # mios.txt: un host por línea (web.ejemplo.com, *.ejemplo.com, una IP o red CIDR); sustituye a --confirmar-objetivos y rechaza, antes de conectar, lo que no esté (sin resolver DNS). También en `dominio`
pqc-scan red ejemplo.com                   # además prueba grupo por grupo (un saludo por grupo, sin completar el handshake): aceptados, rechazados, preferido y HelloRetryRequest
pqc-scan verificar reportes.zip            # un tercero comprueba, sin red, que la carpeta o el .zip no cambió, y con qué versión de las reglas se revisó
pqc-scan red --desde inventario.ini        # arma la lista desde Ansible, ~/.ssh/config, known_hosts o un kubeconfig (servidores y certificados, también `certificate-authority` y `client-certificate` con ruta si están dentro de su carpeta, que `--raiz CARPETA` puede cambiar, y el aviso `PQC-K8S-001` por `insecure-skip-tls-verify: true` (amarillo solo con `server` `https` en loopback literal y sin `proxy-url`; rojo en lo demás; lee `tls-server-name`); nunca llaves ni tokens), sin conectarse; escribe lista-red.csv para revisarla y luego: red --lista lista-red.csv --confirmar-objetivos
pqc-scan arreglar dependencias requirements.txt   # también package.json, pom.xml, build.gradle (también `libs.versions.toml`, `gradle.properties` y `ext`) y los de C/C++: diff; solo cambia lo que tiene fuente; no corre pip, npm, mvn ni gradle
pqc-scan tareas listar                     # tu lista de pendientes (rojos y amarillos de producción) con estado, responsable y fecha; también: tareas cambiar, tareas csv
pqc-scan cuestionario resultado.json --html cuestionario.html   # respuestas con datos para el cuestionario de seguridad de un cliente o aseguradora (inventario y plan, no una promesa)
```

Otros comandos de inventario y evidencia: `pqc-scan cbom --unir` (un inventario de toda la empresa), `pqc-scan verificar-manifiesto CARPETA` (¿cambió algo en los reportes?), `pqc-scan verificar CARPETA|ZIP` (lo mismo para un tercero; solo prueba que los archivos coinciden con el manifiesto, no quién los hizo, sin red, con avisos de versión y fechas y en ES/EN), `pqc-scan junta` (carta de una hoja para la junta), `pqc-scan captura` (TLS, SSH y QUIC desde tu propia captura de red) y `pqc-scan sbom` (SBOM de un proveedor). La lista completa, con sus opciones, está en [COMANDOS.md](COMANDOS.md). Qué hace cada comando con la red: [PRIVACIDAD.md](../PRIVACIDAD.md).

Otras salidas: `--markdown resumen.md` (tabla para el PR), `--codequality gl.json`
(reporte de GitLab) y `--anotaciones-github` (marcas en las líneas del PR).

Reportes (todo local, sin red; nunca incluyen código, solo regla, archivo y línea):

```
pqc-scan resumen pqc.json --plan plan.json --html resumen.html   # 1 página para el dueño, con «Cuándo» en cada problema
pqc-scan resumen pqc.json --pdf resumen.pdf   # el mismo resumen en PDF (carta), armado en tu computadora y sin navegador
pqc-scan reporte-tecnico pqc.json --plan plan.json --md tecnico.md   # matriz de riesgo (Mosca) y hoja de ruta en español; con --historial suma «Qué cambió desde el último escaneo»
pqc-scan reporte-eua pqc.json --plan plan.json --salida eua/          # lo mismo en inglés, con CBOM (con --historial, «What changed since the last scan» solo con conteos)
# eua/report-data.json (formato 2, ver findings_format): los hallazgos van como filas con índices a finding_tables; para volver a la lista completa: python -c "import json; from tepantli.reportes.eua import expandir; print(expandir(json.load(open('eua/report-data.json'))))"
pqc-scan reporte-eua pqc.json --salida eua/ --pdf   # además escribe eua/report.pdf (carta, sin navegador, solo cuentas)
pqc-scan avance --historial .pqc/historial --idioma es --salida avance.html   # qué mejoró desde la última vez (no se manda solo)
```

Los tres usan el mismo cálculo (`tepantli/reportes/plan.py`), así que los números coinciden.

Código de salida: `0` sin problemas, `1` hay hallazgos al nivel de `--falla-en`
o peor (por defecto rojo), `2` error.

### El texto de tu código no se guarda

Por defecto el JSON (`--json`), el historial `.pqc/historial/`, el CBOM, el panel y la app **no llevan el texto de la línea de código**: solo regla, nivel, algoritmo, archivo, línea, contexto, explicación y arreglo. Así un secreto escrito en un comentario no se queda en ningún archivo. Si de verdad lo quieres (por ejemplo para depurar), pídelo: `pqc-scan codigo . --json r.json --incluir-fragmento`; el historial lo quita igual salvo que también uses `pqc-scan historial guardar r.json --incluir-fragmento`. La carpeta `.pqc/` se crea con un `.gitignore` que contiene `*`. Lo vigila `tests/test_privacidad.py`.

### Ejemplo de salida

```text
$ pqc-scan codigo .
Semáforo: ROJO  (rojo 2, amarillo 1, verde 1)
[ROJO] PQC-RSA-001 RSA-2048 — app/llaves.py:12
    Qué pasa: RSA se rompe con una computadora cuántica (algoritmo de Shor). ...
    Cómo arreglarlo: Para cifrar o intercambiar llaves usa ML-KEM (FIPS 203), de preferencia en modo híbrido (X25519MLKEM768). ...
[ROJO] PQC-SHA1-001 SHA-1 — app/firmas.py:30
    Qué pasa: SHA-1 ya está roto hoy (se pueden fabricar colisiones); no hace falta una computadora cuántica.
    Cómo arreglarlo: Usa SHA-256 o, mejor, SHA-384 / SHA-3. ...
[AMARILLO] PQC-TLS-002 TLS 1.2 — deploy/nginx.conf:8
    ...
[VERDE] PQC-PQ-001 X25519MLKEM768 — app/tls.go:20
    ...
```

### Qué revisa

| Dónde | Qué |
|---|---|
| Python, JavaScript/TypeScript, Go, Java (reglas genéricas) | RSA (con tamaño: `key_size=2048`, `modulusLength: 2048`, `rsa.GenerateKey(rand, 2048)`, `initialize(2048)`), ECDSA/ECDH y curvas (P-256, secp256r1, prime256v1...), Ed25519/X25519, DH, DSA, SHA-1, MD5, JWT RS256/ES256 |
| Rust | crates `rsa`, `ring` (`RSA_PKCS1_2048_...` da el tamaño), `p256`/`k256`, `ed25519-dalek`, `x25519-dalek`; verdes: `ml-kem`, `pqcrypto-*`, `oqs`; manifiesto `Cargo.toml` |
| C# / .NET | `RSA.Create(2048)`, `RSACryptoServiceProvider`, `ECDsa`, `ECDiffieHellman`, `SHA1`/`MD5`, `SslProtocols.Tls11`; verdes: `MLKem`, `MLDsa`, `SlhDsa` (.NET 10; `SlhDsa` es experimental, SYSLIB5006); manifiesto `.csproj` (`PackageReference`, BouncyCastle viejo) |
| Rust y .NET (R19.19) | Rust: `kx_groups` de rustls con solo grupos clásicos (`PQC-RS-010`, amarillo; `X25519MLKEM768` primero lo arregla), `signature::ED25519`, `KeySize::Rsa2048` de aws-lc-rs; Cargo: rustls anterior a 0.23.22 (`PQC-DEP-022`) y rustls con `default-features = false` sin `aws_lc_rs` (`PQC-DEP-023`; tablas aparte y Cargo.lock; no en `[workspace.dependencies]`); Meson `subprojects/*.wrap`. .NET: `GetECDsaPrivateKey`/`GetRSAPublicKey` de certificados y `CngAlgorithm.Rsa`/`ECDsaP256`; csproj: `BouncyCastle.Cryptography` anterior a 2.5.0 (`PQC-DEP-021`); verdes `MLKem`, `MLDsa`, `SlhDsa` |
| PHP | `openssl_pkey_new` con `private_key_type`/`private_key_bits` (también en renglones vecinos), phpseclib RSA/EC, `sodium_crypto_*`, `md5()`/`sha1()` (amarillo si parecen huella: `md5_file`, `md5(uniqid())`); manifiesto `composer.json` |
| Ruby | `OpenSSL::PKey::RSA.new(2048)`, `PKey::EC`, `Digest::MD5`/`SHA1` (amarillo con `.file`), `TLS1_VERSION`; manifiesto `Gemfile` |
| Kotlin / Swift | Kotlin: Android `KEY_ALGORITHM_RSA/EC`, `setKeySize`; Swift: CryptoKit `P256`/`Curve25519`, `SecKeyCreateRandomKey` con `kSecAttrKeyTypeRSA` y `kSecAttrKeySizeInBits`, `Insecure.SHA1/MD5`; verdes `MLKEM768`, `XWing`; manifiesto `Package.swift` |
| Scala, Groovy (`.gradle`, `Jenkinsfile`) y Clojure (R21.1) | Las mismas llamadas JCA/BouncyCastle de Java con la sintaxis de cada uno: Scala `KeyPairGenerator.getInstance("RSA")`, Groovy sin paréntesis (`getInstance 'EC'`, `initialize 2048`), Clojure por interop (`(KeyPairGenerator/getInstance "EC")`, `(.initialize g 1024)`, `(RSAKeyGenParameterSpec. 1024 ...)`); comentarios `//`, `/* */` y `;` / `#_` de Clojure no cuentan; dependencias de BouncyCastle en `build.gradle` (también notación de mapa), `build.sbt`, `project.clj` y `deps.edn` |
| Android en Java y Dart / Flutter (R19.11) | Java: `KeyProperties.KEY_ALGORITHM_RSA/EC/XDH` y rellenos RSA de AndroidKeyStore (`PQC-AND-*`); Swift: `HPKE` con `.P256_HKDF_SHA256`, `.Curve25519_HKDF_SHA256` (`PQC-SW-004`); Dart: clases de `pointycastle` (`RSAKeyGenerator`, `ECKeyGenerator`, `ECDSASigner`, `ECDHBasicAgreement`...) y de `cryptography` (`Ecdsa.p256`, `RsaPss`...) (`PQC-DART-*`); manifiestos `pubspec.yaml` y `pubspec.lock` con `pointycastle`, `cryptography` y `cryptography_flutter` (amarillo) |
| C / C++ (OpenSSL) | `RSA_generate_key_ex`, `EVP_PKEY_RSA` (+ `set_rsa_keygen_bits`), `EC_KEY_new_by_curve_name(NID_X9_62_prime256v1)`, `EVP_PKEY_EC`, `DH_`/`DSA_`, `SHA1()`, `MD5()`, `TLS1_VERSION`; verdes: `EVP_PKEY_ML_KEM`, `"ML-KEM-768"`, `X25519MLKEM768` (OpenSSL 3.5) |
| VB.NET y VB6 (`.vb`, `.bas`, `.cls`, `.frm`) | VB.NET usa las reglas de .NET (`RSACryptoServiceProvider(1024)`, `ECDsa`, `SecurityProtocolType.Tls11`, `ServerCertificateValidationCallback` que regresa `True`); VB6 y CryptoAPI/CNG/CAPICOM (`PQC-WIN-*`): `CALG_RSA_KEYX`, `CALG_MD5`, `CALG_SHA1`, `CALG_DSS_SIGN`, `BCRYPT_RSA_ALGORITHM`, `CAPICOM_HASH_ALGORITHM_SHA1` |
| Delphi / Object Pascal (`.pas`, `.dpr`) | Indy `sslvTLSv1`/`sslvSSLv3` (rojo), `sslvTLSv1_2` (amarillo), `VerifyMode := []`, `TIdHashMessageDigest5`; DCPcrypt/LockBox (`TDCP_md5`, `TLbRSA`); llamadas a OpenSSL (`RSA_generate_key`) |
| Perl (`.pl`, `.pm`, `.t`) | `Crypt::OpenSSL::RSA->generate_key(1024)`, `Crypt::PK::RSA/ECC/DH/DSA/Ed25519`, `Digest::MD5`/`SHA1`, IO::Socket::SSL `SSL_version => 'TLSv1'` y `SSL_verify_mode => SSL_VERIFY_NONE`, LWP `verify_hostname => 0` |
| Lua (`.lua`) | LuaSec `protocol = "tlsv1"` (rojo), `"tlsv1_2"` (amarillo), `verify = "none"`; luaossl `pkey.new{ type = "RSA", bits = 1024 }`, `type = "EC"`. Nombres por confirmar en la lista de pendientes por confirmar (pending-items list) §25 |
| Configuración (nginx, Apache, YAML, scripts, Dockerfile) | `ssl_protocols`/`SSLProtocol` con TLS 1.0/1.1/SSLv3 (rojo) o TLS 1.2 sin grupo híbrido (amarillo), `ssh-keygen -t rsa`, `openssl genrsa`, `openssl req -newkey rsa:...` |
| Infraestructura como código (`PQC-IAC-*`): nginx, Apache, HAProxy, `openssl.cnf` (`MinProtocol`, `Groups`/`Curves`, `CipherString`; sus `.include` solo si están dentro de la raíz), `sshd_config`/`ssh_config`, Kubernetes Ingress (anotaciones `ssl-protocols`/`ssl-ciphers`), cert-manager, Terraform y CloudFormation | Protocolos TLS viejos (001, rojo), grupos/curvas sin `X25519MLKEM768` (002) o sin grupo híbrido visible (003) en amarillo, híbrido presente (004, verde), cifrados rotos (005); SSH: `KexAlgorithms` sin `mlkem768x25519-sha256`/`sntrup761x25519-sha512` (006), intercambio débil (007), híbrido (008), `ssh-rsa`/`ssh-dss` (009); llaves de certificado RSA/ECDSA en cert-manager (010), ACM `key_algorithm` (011), `tls_private_key` (012); `min_tls_version` de Azure/GCP (013-014), perfil `COMPATIBLE` y PQ diferido de GCP (015-016). Los comentarios no se marcan. Políticas de AWS ALB (`ssl_policy`/`SslPolicy`, Terraform y CloudFormation) y CloudFront: `PQC-CLOUD-*`, con la política PQ `ELBSecurityPolicy-TLS13-1-2-PQ-2025-09`. En CloudFront y Google Cloud el híbrido ML-KEM viene activo por defecto (según su documentación); en Azure el arreglo dice "verificar con el proveedor" |
| Móvil y contenedores (`PQC-MOV-*`): Android (`network_security_config.xml`, `AndroidManifest.xml`), iOS (`Info.plist`, ATS), Dockerfile, docker-compose, Helm `values.yaml` | Tráfico sin cifrar permitido (001/002, rojo), confianza en certificados de usuario (003) y pines SHA-1 (004); ATS apagado (010, rojo), excepciones de ATS (011), TLS 1.0/1.1 mínimo (012), sin secreto perfecto (013); OpenSSL del Dockerfile con TLS viejo o `SECLEVEL=0` (020), Node con `--tls-min-v1.0/1.1` (021), verificación de certificados apagada (022); Helm: TLS mínimo viejo (030), TLS desactivado (031) y llaves RSA/ECDSA en `privateKey` (reutiliza PQC-IAC-010). No se adivina la versión de OpenSSL de una imagen base (ver PQC-DEP-003 y la lista de pendientes por confirmar (pending-items list) §15) |
| Servicios (`PQC-SVC-*`), por nombre de archivo: Postfix `main.cf`/`master.cf`, Dovecot (`dovecot.conf`, `conf.d/NN-*.conf`), `postgresql.conf`, `my.cnf`/`mysqld.cnf`/`mariadb.cnf`, `redis.conf`, `java.security` (y `jdk.tls.namedGroups` en cualquier archivo) | Sin TLS o solo oportunista (001, 002, 010, 020, 040), protocolos TLS 1.0/1.1 permitidos (003, 011, 021, 030, 041, 050), SSL excluido pero no TLS 1.0/1.1 (004), curvas o grupos sin ML-KEM (005, 060; verde 006, 061), `require_secure_transport` apagado (031), SHA-1 y RSA corto sin bloquear en `jdk.tls.disabledAlgorithms` (051, 052). Los comentarios no se marcan. Los nombres de opciones están por confirmar con la documentación de cada programa (la lista de pendientes por confirmar (pending-items list) §16) |
| VPN (`PQC-VPN-*`): strongSwan (`swanctl.conf` `proposals`/`esp_proposals` y `ipsec.conf` `ike=`/`esp=`: grupos modp de menos de 2048 bits en rojo, modp más grandes y curvas ecp/x25519 sin ML-KEM en amarillo, ML-KEM `keX_mlkem768` en verde), OpenVPN (`tls-version-min` 1.0/1.1, `tls-version-max` bajo, `tls-groups` sin ML-KEM, `cipher`/`data-ciphers` con BF-CBC o DES, `auth SHA1`) y WireGuard (aviso informativo: Curve25519 sin parte postcuántica estándar; `PresharedKey` como capa extra) | `swanctl.conf`, `ipsec.conf`, `*.ovpn` y `.conf` de OpenVPN o WireGuard |
| Malla y proxys (`PQC-MALLA-*`): Istio (`PeerAuthentication`/`DestinationRule` con mTLS `DISABLE`/`PERMISSIVE`, `minProtocolVersion`, `enableAutoMtls`), Envoy (`tls_minimum_protocol_version`, `tls_maximum_protocol_version`, `ecdh_curves` sin ML-KEM), Linkerd (`linkerd.io/inject: disabled`, `skip-*-ports`, `NetworkAuthentication` abierta), Traefik (`minVersion`, `maxVersion`, `curvePreferences`), Caddy (`protocols`, `curves` en `Caddyfile`) | TLS viejo o sin TLS 1.3, cifrado mutuo apagado y curvas fijadas sin el híbrido X25519MLKEM768 (amarillo); verde si la lista ya trae un grupo ML-KEM. Con fuente de sus repositorios: Caddy (`curves` en Caddyfile y JSON), Envoy (`ecdh_curves`), Traefik (YAML, TOML, CRD y etiquetas), Istio (`ecdhCurves`, `COMPLIANCE_POLICY=pqc`) y Consul Connect (`ECDHCurves`); `pqc-scan arreglar malla ARCHIVO` propone el cambio. Lo que sigue por confirmar está en la lista de pendientes por confirmar (pending-items list) |
| Scripts y cuadernos (`PQC-SCR-*`): Bash/sh, PowerShell, `.bat`, Makefile y `RUN` de Dockerfile (`openssl genrsa`, `req -newkey rsa:N`, `genpkey`, `ecparam`, `ssh-keygen -t rsa/dsa/ecdsa/ed25519` con `-b`), SQL con pgcrypto (`gen_salt('md5'/'des'/'xdes')`, `digest(..., 'md5'/'sha1')`) y cuadernos Jupyter `.ipynb` (solo celdas de código, con número de celda y línea; las salidas no se leen ni se guardan) | Llaves RSA/curva elíptica/DSA que se generan hoy y se usarán años (rojo), y contraseñas con métodos viejos. `openssl dgst -sha1/-md5` y `md5(`/`sha1(` siguen con las reglas genéricas, sin avisos repetidos. Opciones por confirmar: la lista de pendientes por confirmar (pending-items list) §21 |
| JWT en archivos de configuración (`PQC-JWTC-*`): JSON, YAML, TOML, `.properties`, `.env` con `alg`/`algorithm`/`jwt.algorithm`; `jwks.json` (`kty` RSA/EC/OKP con tamaño o curva); exportaciones de Keycloak (proveedores de llaves `rsa-generated`/`ecdsa-generated`, algoritmos de clientes) y Auth0 (`jwt_configuration.alg`) | RS*/PS*, ES*/EdDSA y llaves RSA/EC publicadas (amarillo); secreto HMAC literal de menos de 32 bytes, `alg: none` y JWKS con parte privada (rojo). **Nunca se guarda ni se muestra un secreto ni el material de una llave** (el fragmento sale con `<oculto>`). Nombres por confirmar: la lista de pendientes por confirmar (pending-items list) §23 |
| Llaves en servicios de llaves de la nube (`PQC-KMS-*`): AWS KMS (`customer_master_key_spec`, `key_spec`, `KeySpec` en Terraform y CloudFormation), Google Cloud KMS (`version_template.algorithm`) y Azure Key Vault (`key_type`, `key_size`, `curve` en Terraform; `kty`, `keySize`, `curveName` en Bicep y ARM) | RSA de 2048 bits (rojo), RSA de más bits y curvas elípticas (amarillo); `ML_DSA_*`, `ML_KEM_*`, `KEM_XWING` y `PQ_SIGN_*` (verde, solo en AWS y Google; Azure no los trae en sus especificaciones) |
| PKI de la empresa (`PQC-PKI-*`): HashiCorp Vault PKI (`key_type`, `key_bits`, `parameter_set` en `vault_pki_secret_backend_role`/`_root_cert`/`_intermediate_cert_request` y en `vault write` de roles y CA), cert-manager con CA propia (`Certificate` con `isCA: true`, `privateKey.algorithm`; `Issuer`/`ClusterIssuer` de tipo `ca`) y step-ca (`kty`/`crv` de los provisioners JWK en `ca.json`) | RSA de 2048 bits o sin tamaño (rojo), RSA mayor, curvas y Ed25519 (amarillo); `ml-dsa` de Vault y `MLDSA` de cert-manager (verde). Nunca se lee ni se guarda material de llave |
| Dependencias de C/C++: `CMakeLists.txt` y `*.cmake` (`find_package`, `FetchContent_Declare`, `ExternalProject_Add`, `pkg_check_modules`), `conanfile.txt` y `conanfile.py`, `vcpkg.json` (`version>=` y `overrides`), `meson.build` (`dependency('openssl', version: ...)`) | OpenSSL anterior a 3.5 y LibreSSL anterior a 4.2, wolfSSL anterior a 5.8 y Mbed TLS (amarillo); liboqs (verde). Solo lo escrito en el archivo: sin versión no se adivina. BoringSSL no se marca (sin versiones numeradas) |
| Windows y OpenPGP (`PQC-SCH-*`, `PQC-PGP-*`) | Schannel/IIS: exportaciones `.reg`, PowerShell del módulo TLS y `applicationHost.config` (protocolos viejos activados, TLS 1.2/1.3 apagados, cifrados débiles, `EccCurves` con o sin ML-KEM). OpenPGP: llaves públicas `.asc`, `.gpg`, `.pgp` (RSA menor de 2048, DSA y ElGamal rojo; RSA y curvas: amarillo si solo firman, rojo si cifran o no se sabe). No guarda material de llave |
| DNSSEC (`PQC-DNSSEC-*`) | Zonas (`*.zone`, `db.*`), llaves de `dnssec-keygen` (`K*.key`) y `named.conf` de BIND, con la misma tabla de algoritmos que `pqc-scan dominio --dns` |
| PHP, Ruby y Erlang/Elixir | PHP: `openssl_sign`/`openssl_verify` sin algoritmo, `openssl_seal`, phpseclib 4; Ruby: `groups=`; Erlang/Elixir: `crypto`, `public_key`, `supported_groups`. Con la fuente de cada regla |
| CA y certificados administrados en la nube (`PQC-CAC-*`) | AWS Private CA (`aws_acmpca_certificate_authority`, `AWS::ACMPCA::CertificateAuthority`), Google (`google_privateca_certificate_authority`, Certificate Manager) y Azure (`azurerm_key_vault_certificate`): RSA y curvas en amarillo, RSA menor de 2048 en rojo |
| Azure en Bicep y plantillas ARM (`PQC-AZ-*`) | Application Gateway `sslPolicy`, `minimumTlsVersion` / `minTlsVersion` y política de certificados de Key Vault; un valor que viene de un parámetro no se marca |
| Llaves y certificados (`.pem`, `.key`, `id_rsa`...) | `BEGIN RSA/EC/DSA PRIVATE KEY` (rojo) y otros PEM (amarillo: revisar con `pqc-scan red --archivo-cert`) |
| Dependencias (`requirements*.txt`, `pyproject.toml`, `package.json`, `go.mod`, `pom.xml`, `build.gradle`, `Cargo.toml`, `*.csproj`, `composer.json`, `Gemfile`, `Package.swift`) | Librerías de cripto clásica (pycryptodome, rsa, ecdsa, node-rsa, jsrsasign, elliptic, golang.org/x/crypto, BouncyCastle < 1.79...) en amarillo "revisar uso"; librerías postcuánticas (liboqs-python, @noble/post-quantum, pqcrypto, crystals-*...) en verde |

Los comentarios de licencia/copyright al inicio de un archivo (p. ej. "RSA Data Security, Inc. MD5") no cuentan como hallazgo.

RSA de menos de 2048 bits sale como `PQC-RSA-002`: además de lo cuántico, ya es
débil hoy. Cada regla tiene un id estable (`PQC-RSA-001`, `PQC-ECC-001`, ...).

Los comentarios y docstrings (`#`, `//`, `/* */`, `=begin`, `"""`) no se marcan, y los archivos de servidor sin extensión (`sites-available/*`, `sites-enabled/*`, `conf.d/*`, `nginx.conf`...) sí se revisan.

Cada hallazgo trae `contexto` (`produccion`, `prueba` o `ejemplo`, según la carpeta o el nombre del archivo). Lo de pruebas y ejemplos no cambia de nivel, pero en el semáforo cuenta como máximo amarillo ("solo en pruebas/ejemplos"); con `--incluir-pruebas-en-semaforo` cuenta igual que producción. Los algoritmos nombrados solo en el texto de un mensaje de error o log no se marcan.

Se ignoran `node_modules`, `.git`, `venv`, `dist`, `build` (y similares),
archivos binarios, archivos de más de 2 MB y documentación (`.md`, `.txt`;
los `requirements*.txt` sí se leen como dependencias).

### Ignorar a propósito

En la línea: agrega el comentario `pqc-scan: ignorar` (por ejemplo, un SHA-1 que
solo identifica archivos). Para carpetas enteras: crea `.pqcignore` en la raíz
con un patrón por renglón (`pruebas/**`, `*.min.js`).

## Configuración de CI lista para copiar (`ci`)

```
pqc-scan ci --plantilla github        # github | gitlab | jenkins | azure | bitbucket
pqc-scan ci --plantilla azure --idioma en --salida azure-pipelines.yml
```

Imprime la plantilla (no escribe nada, salvo en `--salida` si tú lo pides). Cada una instala pqc-scan desde tu copia del repositorio de Tepantli (reemplaza `REEMPLAZA-CON-TU-ESPEJO`; todavía no hay una pública), revisa **solo las líneas nuevas** contra la rama base (`codigo --diff`), muestra el resumen sin código (rojos nuevos contra la base, comparados con `git archive` local) y **falla con rojos nuevos**. Sin descargas con curl/wget, sin tokens nuevos. GitHub usa la acción del repositorio y las acciones de terceros con los SHA ya fijados aquí (pon el SHA de un commit tuyo revisado en lugar de `REEMPLAZA-CON-EL-SHA`); GitLab entrega además el reporte Code Quality; en los demás se archivan los reportes (en Azure solo la carpeta `pqc-informe`, nunca el repositorio). La sintaxis de Jenkins, Azure y Bitbucket está escrita de memoria: por confirmar (la lista de pendientes por confirmar (pending-items list)).

## Revisar antes de cada commit (`gancho`)

```bash
pqc-scan gancho instalar   # escribe .git/hooks/pre-commit (solo cuando tú lo corres)
pqc-scan gancho probar     # dice si está instalado y qué haría con lo que tienes preparado (git add)
pqc-scan gancho quitar     # lo quita (solo si lo puso pqc-scan)
```

Al hacer `git commit`, el gancho revisa **solo lo que entra en el commit** (`git diff --cached`: las líneas nuevas de los archivos preparados, tal como quedarían) y **bloquea los rojos nuevos de producción**. Los rojos que ya existían, lo que esté en pruebas o ejemplos y los amarillos no bloquean. Respeta `pqc-scan: ignorar`, `.pqcignore` y `excepciones.json` (en la raíz del repo o en `.pqc/`, si existe; también `--excepciones`). Se salta una vez con `git commit --no-verify`. No pisa un gancho que ya tengas: avisa y te dice cómo sumarlo (`pqc-scan gancho ejecutar || exit 1`). La salida lleva regla, algoritmo, archivo, línea y el arreglo corto, nunca tu código; no usa la red. Si no encuentra `pqc-scan` al hacer el commit, avisa y deja pasar.

Con el framework [pre-commit](https://pre-commit.com): el archivo `.pre-commit-hooks.yaml` (en la raíz de este repositorio) define el hook `pqc-scan` (`language: unsupported`, pre-commit 4.4.0 o más nuevo; necesita `pqc-scan` instalado). Mientras el repositorio no sea público, úsalo como hook `local` con `entry: pqc-scan gancho ejecutar` (ejemplo en el propio archivo). Los campos se confirmaron contra la documentación oficial del framework (R14.4).

## Revisar tu instalación (`doctor`)

```bash
pqc-scan doctor            # o --idioma en, o --json
pqc-scan mcp --probar      # saludo MCP local: dice si está listo para conectar a tu IA
```

`doctor` mira, **sin internet** y sin cambiar nada tuyo: la versión de Python (3.10 o más), el OpenSSL que usa
Python y si esta computadora puede ofrecer el intercambio híbrido `X25519MLKEM768` (hace falta OpenSSL 3.5 o más;
si tu Python no deja fijar el grupo, se deduce por la versión), la librería `cryptography`, `git` y si se puede
escribir en `.pqc/`. Cada punto sale en verde, amarillo o rojo con qué hacer; el código de salida es 1 solo si algo
está en rojo. Un OpenSSL anterior a 3.5 no afecta al escáner; solo a probar conexiones desde esa computadora.
`pqc-scan mcp --probar` arranca el servidor MCP como subproceso (sin red), hace `initialize`, `tools/list` y
(si el servidor anuncia recursos) `resources/list`, y dice «Listo para conectar a tu IA» o qué falló.

## Con tu IA (Claude Code y otros clientes MCP)

`pqc-scan mcp --raiz .` es un servidor MCP local (stdio) con las herramientas
`escanear`, `explicar_hallazgo`, `sugerir_cambio`, `reverificar`, `arreglar_tls`
(solo propone el diff, salvo `aplicar=true`) y `arreglos_servicios` (diff y avisos «a mano»
para PostgreSQL, Redis, Postfix y Dovecot; solo propone, nunca escribe), además de `tareas_pendientes`,
`cuestionario`, `comparar` e `inventario_sin_red` (solo lectura: la IA no puede marcar tareas como hechas; `comparar` lee el historial `.pqc/historial` y dice qué hallazgos son nuevos, resueltos o regresaron, sin escanear; `inventario_sin_red` lee un
inventario de Ansible, ssh_config, known_hosts o kubeconfig dentro de `--raiz`, sin conectarse a nada). En Claude Code:

```bash
claude mcp add --transport stdio pqc-scan -- pqc-scan mcp --raiz .
```

Cómo conectarlo a otros clientes y qué hace cada herramienta: [`tepantli/mcp/LEEME.md`](tepantli/mcp/LEEME.md).

## GitHub Actions

La Action está en `.github/actions/pqc-scan`. En un pull request revisa solo las
líneas nuevas; si entra criptografía vieja, el check sale en **rojo**, con una
tabla (nivel, archivo:línea, algoritmo, qué pasa, cómo arreglarlo) en el resumen
del job y marcas en las líneas del PR. En `push` hace un escaneo completo.

```yaml
# .github/workflows/pqc-scan.yml
on: [pull_request]
permissions:
  contents: read
jobs:
  pqc:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0          # necesario para comparar contra la rama base
      - uses: TU-CUENTA/tepantli/.github/actions/pqc-scan@REEMPLAZA-CON-EL-SHA   # tu copia del repositorio; fíjala por SHA de un commit que hayas revisado, nunca @main
        with:
          falla-en: rojo          # o amarillo
          # excluir: "pruebas/** vendor/**"
```

(Dentro de este mismo repositorio se usa `uses: ./.github/actions/pqc-scan`;
ver `.github/workflows/pqc-scan.yml`.) Deja el reporte en `pqc.json`,
`pqc-cbom.json` y `pqc-resumen.md`.

Para hacer fallar el CI por la letra A–E del reporte del dueño (la misma que ves en `pqc-scan resumen`),
agrega `--fallar-con D` a `pqc-scan resumen` o a `pqc-scan codigo`: sale con código 1 si la letra es D o peor.
Sin letra (no hay escaneo de código ni de red) no falla, pero lo avisa. En la Action, la entrada opcional `fallar-con: D` (solo A–E; vacía = sin cambio; otro valor es error) pasa esa opción, e `insignia: pqc-insignia.svg` pasa `--insignia` (escribe el SVG en el runner; no lo sube a ningún lado).
In the Action, the optional input `fallar-con: D` (A–E only; empty = unchanged; anything else is an error) passes that option, and `insignia: pqc-badge.svg` passes `--insignia` (writes the SVG on the runner; it uploads it nowhere).

### Resumen del job (`$GITHUB_STEP_SUMMARY`)

La Action escribe en el resumen del job un Markdown corto: semáforo, conteos, los
**rojos nuevos** respecto a la rama base (tabla regla / archivo / línea / arreglo
corto), los hallazgos que **cambiaron** de algoritmo o regla, un enlace a la
documentación de reglas y el aviso de que **no es una certificación** ni
garantía de cumplimiento legal. **Nunca incluye texto de tu código.** Todo se
hace dentro del runner: la base se escanea con `git archive` (sin red y sin
tokens nuevos). Elige el idioma con `idioma: es` (por defecto) o `idioma: en`.

Si usas excepciones aprobadas, pasa `excepciones: excepciones.json` (ruta desde la raíz del repo; en GitLab, la variable `PQC_EXCEPCIONES`): se escanea con `--excepciones` la base y el PR/MR, y el resumen muestra «Excepciones por vencer o vencidas». Una excepción vencida deja de ocultar el hallazgo. Sin el input, nada cambia.

También puedes generarlo a mano (usa la misma comparación que `reverificar`):

```bash
pqc-scan codigo . --json cabeza.json
pqc-scan resumen-pr --resultados cabeza.json --base base.json --idioma es --salida resumen.md
```

Sin `--base` solo lista los rojos actuales. El código de salida siempre es 0:
quien hace fallar el PR es `pqc-scan codigo`.

### SARIF (opcional, apagado por defecto)

`pqc-scan codigo . --formato sarif --salida pqc.sarif` escribe un archivo SARIF 2.1.0
que GitHub Code scanning (y otras herramientas) entienden. **No lleva el texto de tu
código** (ni `snippet` ni `contextRegion`): solo regla, archivo relativo a la raíz
escaneada (con `/`), línea, nivel, mensaje y ayuda. Rojo sale como `error`, amarillo
como `warning`; lo verde (uso postcuántico) no se incluye, y lo rojo en pruebas o
ejemplos sale como `warning`, igual que en las anotaciones. Si el resultado se pasa de los límites de GitHub (5000 resultados, 10 MB comprimido; según la documentación de GitHub), recorta por severidad (rojo primero) y avisa cuántos hallazgos quedaron fuera; el JSON y el resumen los traen todos.

En la Action, `sarif: "true"` solo **escribe** `pqc.sarif` en el runner; no lo sube a
ningún lado. Para verlo en la pestaña Security de tu repo, prende `subir-sarif: "true"`
(apagado por defecto): la Action sube el SARIF con `github/codeql-action/upload-sarif`
fijada por SHA (`819595899d1cfe1cc8699600736abce75d59edb3`, v4.39.6, licencia MIT). Tu workflow necesita el permiso
`security-events: write`, que **no existe en pull requests de forks** (ahí el paso no puede subir).
La plantilla `pqc-scan ci --plantilla github` ya trae el permiso y el paso.

```yaml
    permissions:
      contents: read
      security-events: write
    steps:
      - uses: TU-CUENTA/tepantli/.github/actions/pqc-scan@REEMPLAZA-CON-EL-SHA   # tu copia; fíjala por SHA de un commit que hayas revisado, nunca @main
        with:
          subir-sarif: "true"
```

### Probar la Action

1. Crea una rama y agrega en `ejemplos/repo-prueba/app.py` una línea como
   `LLAVE = rsa.generate_private_key(public_exponent=65537, key_size=2048)`.
2. Abre el PR: el check **pqc-scan** debe salir en rojo, con la explicación y el
   arreglo en el resumen y en la línea agregada.
3. Si lo que ya estaba en `main` tenía RSA, no se marca: solo lo nuevo.

## GitLab CI

Copia `ci/gitlab/pqc-scan.gitlab-ci.yml` a tu proyecto (o inclúyelo) y ajusta
`PQC_ESCANER` para decir de dónde instalar el escáner:

```yaml
include:
  - local: ci/gitlab/pqc-scan.gitlab-ci.yml
variables:
  PQC_ESCANER: "git+https://gitlab.tu-empresa.com/grupo/tepantli.git#subdirectory=escaner"
```

En merge requests compara contra `CI_MERGE_REQUEST_DIFF_BASE_SHA` (solo líneas
nuevas) y falla el pipeline si hay rojo; en la rama principal escanea todo. Guarda
`pqc.json`, `pqc-cbom.json` y `pqc-resumen.md` como artifacts y publica los
hallazgos en el widget de Code Quality del MR.

**Resumen del MR (sin código, sin red extra, sin tokens).** En un merge request
la plantilla también escanea la rama base con `git archive` (local) y genera
`pqc-resumen-pr.md` con semáforo, conteos y **rojos nuevos** (misma comparación que
la GitHub Action y que `reverificar`); queda como artifact (`expose_as: pqc-scan`).
Los rojos nuevos también salen en el MR por el reporte de Code Quality
(`gl-code-quality.json`: `description`, `check_name`, `fingerprint`, `severity`,
`location.path`, `location.lines.begin`). Idioma con `PQC_IDIOMA: "es"` o `"en"`.

Variables de GitLab que usa: `CI_MERGE_REQUEST_DIFF_BASE_SHA` (la base; GitLab 13.7+),
`CI_MERGE_REQUEST_TARGET_BRANCH_SHA` como alterna, `CI_MERGE_REQUEST_TARGET_BRANCH_NAME`,
`CI_PIPELINE_SOURCE`, `CI_COMMIT_BRANCH` y `CI_DEFAULT_BRANCH`. Confirmado en la
documentación oficial de GitLab (2026-12-11): `CI_MERGE_REQUEST_TARGET_BRANCH_SHA` viene
**vacía** en los pipelines de MR normales y solo se llena en los de resultados combinados
(por eso la base principal es `CI_MERGE_REQUEST_DIFF_BASE_SHA`). El reporte Code Quality exige
`description`, `check_name`, `fingerprint`, `severity` (`info`, `minor`, `major`, `critical` o
`blocker`), `location.path` (sin `./`) y `location.lines.begin`. Fuentes: docs.gitlab.com/ci/testing/code_quality
y la referencia de variables predefinidas (archives.docs.gitlab.com/16.2/ee/ci/variables/predefined_variables.html).
Si ninguna variable de base existe, solo
hace el escaneo completo y el resumen no marca "rojos nuevos".

## Pruebas

```bash
cd escaner
PYTHONPATH=. python -m pytest -q
```

## Almacenes de llaves y certificados en disco

`pqc-scan codigo` también revisa, solo leyendo archivos locales (sin red):

- **PKCS#12** (`.p12`/`.pfx`): algoritmo y tamaño del certificado y tipo/tamaño de la llave (nunca se exporta, imprime ni guarda la llave). Si pide contraseña: amarillo "protegido, no se pudo revisar"; para revisarlo, pon la contraseña en una variable de entorno y usa `--contrasena-p12-env NOMBRE` (nunca por argumento; no se guarda).
- **JKS/JCEKS** (`.jks`, `.keystore`, `.truststore`...): se detectan por número mágico (amarillo, "revísalo con keytool -list -v") y se leen los certificados públicos (`trustedCertEntry` y cadenas de llaves) sin contraseña. Las llaves privadas nunca se leen. En JCEKS la lectura se detiene en la primera entrada de llave o secreto (objeto Java serializado); lo que sigue no se ve.
- **PEM con varios certificados** (bundles) y **DER** (`.cer`/`.crt`/`.der`).
- **Llaves privadas PEM sueltas** (en cualquier archivo de texto revisado): rojo "llave privada dentro del código", sin mostrar contenido.
- **Secretos de Kubernetes** (`kind: Secret`, `tls.crt`/`tls.key`): se decodifica `tls.crt`; `tls.key` da aviso rojo sin mostrar contenido. Solo valores en una línea.
- **Vencimiento**: vencido, rojo; menos de 30 días, amarillo.

## Límites conocidos

- Es por patrones de texto, no entiende el código: puede marcar menciones en
  comentarios o cadenas, y no sigue variables (`alg = "RSA"; getInstance(alg)`
  marca la primera línea, no la segunda).
- En modo diff solo se reportan líneas agregadas: si un PR cambia solo
  `initialize(4096)` a `initialize(1024)` en otra línea, el tamaño nuevo no se ve.
- Una dependencia en amarillo no quiere decir que esté mal usada; hay que revisar.
- Es un inventario y una guía de migración, no una garantía de cumplimiento.

## Licencia / License

Apache 2.0: ver `LICENSE` y `NOTICE` en esta carpeta. / Apache 2.0: see `LICENSE` and `NOTICE` in this folder.
