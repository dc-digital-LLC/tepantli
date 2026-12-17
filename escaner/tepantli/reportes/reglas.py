"""Catálogo de TODAS las reglas del escáner y generador de `escaner/REGLAS.md` (ES arriba, EN abajo).

Fuentes:
  - Reglas de código y de lenguajes: se leen directo de `codigo/reglas.py` y `codigo/lenguajes.py`.
  - Dependencias: se usan los textos reales de `codigo/dependencias.py`.
  - Red (TLS, certificados, SSH, alertas) y proveedores: sus hallazgos se arman dentro de cada
    módulo, así que aquí hay una ficha por regla (`_OTRAS`). La prueba `test_reglas.py` vigila
    que ninguna regla nueva del código quede fuera de esta lista.

Para regenerar el archivo:
    cd escaner && PYTHONPATH=. python -m tepantli reglas --formato md --salida REGLAS.md

Solo biblioteca estándar, sin red. Nunca dice «certificado» como promesa: es un inventario.
"""
from __future__ import annotations

import json
import re

from ..codigo import dependencias as _dep
from ..codigo import iac as _iac
from ..codigo import jwtcfg as _jwtc
from ..codigo import agilidad as _agil
from ..codigo import maluso as _maluso
from .. import importar_textos as _imp
from ..codigo import kms as _kms
from ..codigo import azure_iac as _az
from ..codigo import rustls_kx as _rkx
from ..codigo import dependencias_cpp as _dpc
from ..codigo import dnssec as _dnssec
from ..codigo import openpgp as _pgp
from ..codigo import certcloud as _cac
from ..codigo import pki as _pki
from ..codigo import windows as _win
from ..codigo import grupos as _grupos
from ..codigo import dependencias_runtime as _dpr
from ..codigo import malla as _malla
from ..codigo import movil as _movil
from ..codigo import scripts as _scr
from ..codigo import servicios as _svc
from ..codigo import vpn as _vpn
from ..codigo import simetrico as _sim
from ..codigo import lenguajes as _leng
from ..codigo import reglas as _R
from . import fichas_dueno as _fd

NIVELES = ("rojo", "amarillo", "verde")
COMO_REGENERAR = "cd escaner && PYTHONPATH=. python -m tepantli reglas --formato md --salida REGLAS.md"

_GRUPOS = [
    ("codigo", "Código y configuraciones", "Code and configuration files"),
    ("simetrico", "Cifrado simétrico débil (DES, 3DES, RC4, RC2, IDEA, CAST5, RC5, Blowfish, modo ECB) y hashes MD2/MD4",
     "Weak symmetric encryption (DES, 3DES, RC4, RC2, IDEA, CAST5, RC5, Blowfish, ECB mode) and MD2/MD4 hashes"),
    ("maluso", "Mal uso de cifrado en el código (IV o nonce fijo, sal fija, llave escrita en el código)",
     "Encryption misuse in code (fixed IV or nonce, fixed salt, key written in the code)"),
    ("iac", "Infraestructura como código (nginx, Apache, HAProxy, SSH, Kubernetes, Terraform, nube)",
     "Infrastructure as code (nginx, Apache, HAProxy, SSH, Kubernetes, Terraform, cloud)"),
    ("movil", "Móvil y contenedores (Android, iOS, Dockerfile, docker-compose, Helm)",
     "Mobile and containers (Android, iOS, Dockerfile, docker-compose, Helm)"),
    ("servicios", "Servicios: correo, bases de datos, Redis y Java",
     "Services: mail, databases, Redis and Java"),
    ("vpn", "VPN (strongSwan, OpenVPN, WireGuard)", "VPN (strongSwan, OpenVPN, WireGuard)"),
    ("malla", "Malla de servicios y proxys (Istio, Envoy, Linkerd, Consul, Traefik, Caddy)",
     "Service mesh and proxies (Istio, Envoy, Linkerd, Consul, Traefik, Caddy)"),
    ("scripts", "Scripts y cuadernos (Bash, PowerShell, Makefile, Dockerfile, SQL, Jupyter)",
     "Scripts and notebooks (Bash, PowerShell, Makefile, Dockerfile, SQL, Jupyter)"),
    ("jwt", "JWT y llaves en configuración de apps (JWKS, Keycloak, Auth0)",
     "JWT and keys in app configuration (JWKS, Keycloak, Auth0)"),
    ("kms", "Llaves en servicios de llaves de la nube (AWS KMS, Google Cloud KMS, Azure Key Vault)",
     "Keys in cloud key services (AWS KMS, Google Cloud KMS, Azure Key Vault)"),
    ("azure", "Azure en Bicep y plantillas ARM (Application Gateway, política de llaves de Key Vault)",
     "Azure in Bicep and ARM templates (Application Gateway, Key Vault key policy)"),
    ("dnssec", "DNSSEC en archivos de zona y BIND (named.conf, dnssec-keygen)",
     "DNSSEC in zone files and BIND (named.conf, dnssec-keygen)"),
    ("openpgp", "Llaves OpenPGP en el repositorio (.asc, .gpg, .pgp)", "OpenPGP keys in the repository (.asc, .gpg, .pgp)"),
    ("pki", "PKI de la empresa (Vault, cert-manager con CA propia, step-ca)",
     "Company PKI (Vault, cert-manager with its own CA, step-ca)"),
    ("cac", "Credenciales y CA administradas en la nube (AWS Private CA, Google CA Service, Azure Key Vault)",
     "Credentials and managed CAs in the cloud (AWS Private CA, Google CA Service, Azure Key Vault)"),
    ("tlsgrupos", "Grupos TLS fijados en el código (Go, Node, Python, Java)",
     "TLS groups pinned in code (Go, Node, Python, Java)"),
    ("windows", "Windows y IIS (Schannel: archivos .reg, PowerShell del módulo TLS, applicationHost.config)",
     "Windows and IIS (Schannel: .reg files, TLS-module PowerShell, applicationHost.config)"),
    ("almacenes", "Almacenes de llaves y certificados (PKCS#12, JKS, PEM, DER)",
     "Key and certificate stores (PKCS#12, JKS, PEM, DER)"),
    ("agilidad", "Agilidad criptográfica (algoritmo fijo en el código o que llega por variable)",
     "Cryptographic agility (algorithm hard-wired in code or coming from a variable)"),
    ("importar", "Resultados importados (CBOM, testssl.sh, ssh-audit, sslyze: pqc-scan importar)",
     "Imported results (CBOM, testssl.sh, ssh-audit, sslyze: pqc-scan importar)"),
    ("lenguajes", "Código por lenguaje", "Code by language"),
    ("dependencias", "Dependencias", "Dependencies"),
    ("tls", "Servidores: TLS", "Servers: TLS"),
    ("certificados", "Servidores: credenciales digitales (X.509)", "Servers: digital certificates (X.509)"),
    ("ssh", "Servidores: SSH", "Servers: SSH"),
    ("dns", "Dominio: DNSSEC", "Domain: DNSSEC"),
    ("correo", "Dominio: correo (MX, STARTTLS, MTA-STS, TLS-RPT)", "Domain: mail (MX, STARTTLS, MTA-STS, TLS-RPT)"),
    ("web", "Dominio: cabeceras web (HSTS y HTTP/3)", "Domain: web headers (HSTS and HTTP/3)"),
    ("alertas", "Alertas", "Alerts"),
    ("proveedores", "Proveedores", "Providers"),
]

# Fichas de las reglas que se arman dentro de los módulos de red, alertas y proveedores.
# (id, nivel, grupo, detecta_es, detecta_en, por_que_es, por_que_en, arreglo_es, arreglo_en)
_OTRAS = [
    ("PQC-INFO-TAMANO", "verde", "codigo",
     "Archivo saltado porque pesa más que el tope (--max-kb, por defecto 2048 KB).",
     "File skipped because it is larger than the limit (--max-kb, 2048 KB by default).",
     "Es solo un aviso: ese archivo no se revisó y no cambia el semáforo. No se leyó su contenido.",
     "Notice only: that file was not scanned and does not change the traffic light. Its content was not read.",
     "Si quieres que se revise, sube el tope con --max-kb (por ejemplo --max-kb 10240).",
     "To scan it, raise the limit with --max-kb (for example --max-kb 10240)."),
    ("PQC-INFO-NOREVISADO", "amarillo", "codigo",
     "Archivo que el escáner saltó por un error imprevisto al leerlo (solo se guarda la ruta y el tipo de error, nunca el contenido).",
     "File the scanner skipped because of an unexpected error while reading it (only the path and error type are kept, never the content).",
     "No se pudo confirmar que ese archivo esté libre de criptografía vieja, así que el semáforo no queda en verde por él.",
     "It could not be confirmed that this file is free of old cryptography, so it does not count as green.",
     "Revisa ese archivo a mano o reporta el error (sin subir tu código) para que el escáner lo lea.",
     "Check that file by hand or report the error (without uploading your code) so the scanner can read it."),
    ("PQC-INFO-IMAGEN", "verde", "codigo",
     "Parte de una imagen de contenedor (pqc-scan imagen) que no se revisó: rutas absolutas o con `..`, enlaces simbólicos o duros, dispositivos, capas que no se pueden leer (zstd) o topes de tamaño y de número de archivos.",
     "Part of a container image (pqc-scan imagen) that was not scanned: absolute paths or paths with `..`, symbolic or hard links, devices, layers that cannot be read (zstd) or size and file-count limits.",
     "Es solo un aviso: no cambia el semáforo. Esas entradas se rechazan por seguridad o por tope y no se lee su contenido.",
     "Notice only: it does not change the traffic light. Those entries are rejected for safety or by a limit and their content is not read.",
     "Si una llave o configuración quedó fuera, revísala por su ruta original o sube el tope (--max-kb, --max-mb-total, --max-archivos).",
     "If a key or configuration was left out, check it by its original path or raise the limit (--max-kb, --max-mb-total, --max-archivos)."),
    ("PQC-CORREO-001", "amarillo", "correo",
     "El dominio no publica registros MX (o declara un MX nulo): no se revisó ningún servidor de correo.",
     "The domain publishes no MX records (or a null MX): no mail server was checked.",
     "Es informativo: si el dominio no recibe correo, es normal.",
     "Informational: it is normal if the domain receives no mail.",
     "Si el dominio sí debe recibir correo, publica los registros MX que te dé tu proveedor.",
     "If the domain should receive mail, publish the MX records your provider gives you."),
    ("PQC-CORREO-002", "rojo", "correo",
     "Un servidor MX no ofrece STARTTLS (o lo rechaza): el correo le llegaría en texto plano.",
     "An MX server does not offer STARTTLS (or rejects it): mail would reach it in plain text.",
     "Cualquiera en el camino podría leer el correo; tampoco hay cifrado que proteger contra la cosecha de datos para descifrar después.",
     "Anyone on the path could read the mail; there is also no encryption to protect against harvest-now-decrypt-later.",
     "Activa STARTTLS con un certificado válido en el servidor de correo o pídeselo a tu proveedor.",
     "Enable STARTTLS with a valid certificate on the mail server or ask your provider."),
    ("PQC-CORREO-003", "amarillo", "correo",
     "No se pudo revisar un servidor MX (no conectó; muchas redes bloquean el puerto 25 de salida).",
     "An MX server could not be checked (no connection; many networks block outbound port 25).",
     "Sin conexión no se sabe si cifra el correo.", "Without a connection it is unknown whether it encrypts mail.",
     "Corre el comando desde un servidor sin bloqueo del puerto 25.",
     "Run the command from a server that does not block port 25."),
    ("PQC-CORREO-004", "amarillo", "correo",
     "El dominio no publica MTA-STS (no hay TXT `v=STSv1` en `_mta-sts`).",
     "The domain does not publish MTA-STS (no `v=STSv1` TXT at `_mta-sts`).",
     "Es informativo: sin MTA-STS un atacante en el camino puede quitar el STARTTLS.",
     "Informational: without MTA-STS an attacker on the path can strip STARTTLS.",
     "Publica una política MTA-STS, empezando en modo `testing`.",
     "Publish an MTA-STS policy, starting in `testing` mode."),
    ("PQC-CORREO-005", "amarillo", "correo",
     "El dominio no publica TLS-RPT (no hay TXT `v=TLSRPTv1` en `_smtp._tls`).",
     "The domain does not publish TLS-RPT (no `v=TLSRPTv1` TXT at `_smtp._tls`).",
     "Es informativo: no recibirás avisos cuando otros servidores no puedan cifrar el correo hacia ti.",
     "Informational: you will get no reports when other servers cannot encrypt mail to you.",
     "Publica un TXT `v=TLSRPTv1; rua=mailto:...` con un buzón tuyo.",
     "Publish a `v=TLSRPTv1; rua=mailto:...` TXT with a mailbox of yours."),
    ("PQC-CORREO-006", "amarillo", "correo",
     "No se pudo consultar el DNS del correo del dominio.",
     "The domain's mail DNS records could not be queried.",
     "Sin respuesta del resolvedor no se sabe qué servidores de correo tiene.",
     "Without an answer from the resolver it is unknown which mail servers it has.",
     "Repite con --resolvedor IP de un resolvedor que funcione.",
     "Retry with --resolvedor IP of a working resolver."),
    ("PQC-CORREO-007", "verde", "correo",
     "El dominio publica MTA-STS y TLS-RPT (solo se ve el registro TXT; la política no se descarga ni se valida).",
     "The domain publishes MTA-STS and TLS-RPT (only the TXT record is seen; the policy is not downloaded or validated).",
     "El correo entre servidores tiene protección contra quitar el cifrado y avisos de fallas.",
     "Server-to-server mail is protected against encryption stripping and gets failure reports.",
     "Nada que hacer; pasa la política a `enforce` cuando ya funcione.",
     "Nothing to do; move the policy to `enforce` once it works."),
    ("PQC-WEB-001", "amarillo", "web",
     'El sitio no manda la cabecera HSTS (Strict-Transport-Security).',
     'The site does not send the HSTS (Strict-Transport-Security) header.',
     'Es informativo: sin HSTS un atacante en el camino puede forzar la versión sin cifrar en la primera visita.',
     'Informational: without HSTS an attacker on the path can force the unencrypted version on the first visit.',
     'Agrega `Strict-Transport-Security: max-age=31536000; includeSubDomains` en tu servidor web o CDN.',
     'Add `Strict-Transport-Security: max-age=31536000; includeSubDomains` on your web server or CDN.'),
    ("PQC-WEB-002", "amarillo", "web",
     'La cabecera HSTS trae un max-age bajo (menos de 180 días) o inválido.',
     'The HSTS header has a low (under 180 days) or invalid max-age.',
     'Con poco tiempo, el navegador olvida pronto que debe usar HTTPS.',
     'With a short time the browser soon forgets it must use HTTPS.',
     'Sube `max-age` a 31536000 (1 año) cuando todo el sitio funcione por HTTPS.',
     'Raise `max-age` to 31536000 (1 year) once the whole site works over HTTPS.'),
    ("PQC-WEB-003", "verde", "web",
     'El sitio manda HSTS con un max-age suficiente.',
     'The site sends HSTS with a sufficient max-age.',
     'El navegador usará siempre HTTPS con este dominio.',
     'Browsers will always use HTTPS for this domain.',
     'Nada que hacer.',
     'Nothing to do.'),
    ("PQC-WEB-004", "verde", "web",
     'El sitio anuncia HTTP/3 (Alt-Svc con h3). Informativo: no se prueba QUIC.',
     'The site advertises HTTP/3 (Alt-Svc with h3). Informational: QUIC is not probed.',
     'HTTP/3 usa TLS 1.3 y por eso puede usar ML-KEM; `pqc-scan captura` lo puede comprobar en una captura propia.',
     'HTTP/3 uses TLS 1.3, so it can use ML-KEM; `pqc-scan captura` can check it in your own capture.',
     'Nada que hacer.',
     'Nothing to do.'),
    ("PQC-WEB-006", "amarillo", "web",
     'El sitio redirige a otro dominio, puerto o a HTTP: no se siguió.',
     'The site redirects to another domain, port or HTTP: it was not followed.',
     'Solo se revisa el dominio que escribiste; las cabeceras son las de la primera respuesta.',
     'Only the domain you typed is checked; the headers are from the first response.',
     'Corre el comando también sobre el destino, si es tuyo.',
     'Run the command on the target too, if it is yours.'),
    ("PQC-WEB-007", "amarillo", "web",
     'No se pudo hacer la petición HEAD por HTTPS.',
     'The HTTPS HEAD request could not be made.',
     'Sin respuesta no se saben las cabeceras.',
     'Without an answer the headers are unknown.',
     'Revisa que el sitio responda por HTTPS y repite.',
     'Check that the site answers over HTTPS and retry.'),
    ("PQC-DNS-001", "amarillo", "dns",
     "El dominio no tiene DNSSEC (sin DNSKEY ni DS).", "The domain has no DNSSEC (no DNSKEY or DS).",
     "Es informativo: hoy no existe un algoritmo DNSSEC postcuántico estándar.",
     "Informational: no standard post-quantum DNSSEC algorithm exists yet.",
     "Considera activar DNSSEC con ECDSA P-256 o Ed25519 con tu registrador o DNS.",
     "Consider enabling DNSSEC with ECDSA P-256 or Ed25519 at your registrar or DNS host."),
    ("PQC-DNS-002", "rojo", "dns",
     "DNSSEC usa un algoritmo obsoleto (SHA-1) o una llave RSA corta.",
     "DNSSEC uses an obsolete algorithm (SHA-1) or a short RSA key.",
     "Es débil hoy y además no es postcuántico.", "It is weak today and not post-quantum.",
     "Cambia a RSASHA256 con 2048+ bits o, mejor, ECDSAP256SHA256 / ED25519.",
     "Move to RSASHA256 with 2048+ bits or, better, ECDSAP256SHA256 / ED25519."),
    ("PQC-DNS-003", "amarillo", "dns",
     "DNSSEC usa RSA o curvas elípticas.", "DNSSEC uses RSA or elliptic curves.",
     "Una computadora cuántica podría romperlos; aún no hay reemplazo estándar en DNSSEC.",
     "A quantum computer could break them; DNSSEC has no standard replacement yet.",
     "Espera el estándar y vigila a tu proveedor de DNS.", "Wait for the standard and follow your DNS provider."),
    ("PQC-DNS-006", "verde", "dns",
     "DNSSEC usa una firma postcuántica (ML-DSA), aún de borrador.",
     "DNSSEC uses a post-quantum signature (ML-DSA), still a draft.",
     "BIND 9 trae ML-DSA-44 (número 18) como experimental: no es estándar del IETF y pocos resolvedores lo validan.",
     "BIND 9 ships ML-DSA-44 (number 18) as experimental: it is not an IETF standard and few resolvers validate it.",
     "Nada que hacer; confirma que tus resolvedores y tu proveedor de DNS lo soportan.",
     "Nothing to do; check that your resolvers and DNS provider support it."),
    ("PQC-DNS-007", "amarillo", "dns",
     "DNSSEC usa un número de algoritmo fuera de la lista confirmada (por confirmar).",
     "DNSSEC uses an algorithm number outside the confirmed list (to be confirmed).",
     "Ninguna fuente oficial leída confirma ese algoritmo (por ejemplo 17, 19 o 23), así que no se marca como postcuántico.",
     "No official source read confirms that algorithm (for example 17, 19 or 23), so it is not marked post-quantum.",
     "Búscalo en el registro de algoritmos DNSSEC de IANA; si no es postcuántico, trátalo como clásico.",
     "Look it up in the IANA DNSSEC algorithm registry; if it is not post-quantum, treat it as classical."),
    ("PQC-DNS-004", "amarillo", "dns",
     "El registro DS usa un digest SHA-1.", "The DS record uses a SHA-1 digest.",
     "SHA-1 es débil.", "SHA-1 is weak.",
     "Pide a tu registrador un DS con SHA-256.", "Ask your registrar for a SHA-256 DS."),
    ("PQC-DNS-005", "amarillo", "dns",
     "No se pudo comprobar DNSSEC.", "DNSSEC could not be checked.",
     "No se obtuvo respuesta útil del resolvedor.", "No useful answer came back from the resolver.",
     "Repite con --resolvedor IP de un resolvedor que soporte DNSSEC.",
     "Repeat with --resolvedor IP of a resolver that supports DNSSEC."),
    ("PQC-EXC-001", "amarillo", "alertas",
     "Una excepción aprobada vence en 30 días o menos.", "An approved exception expires in 30 days or less.",
     "Cuando vence, la excepción deja de ocultar el hallazgo y vuelve a contar en el semáforo.",
     "Once it expires, the exception stops hiding the finding and counts again in the traffic light.",
     "Renueva la excepción en excepciones.json (nueva fecha y rol que la aprueba) o resuelve el tema.",
     "Renew the exception in excepciones.json (new date and approving role) or resolve the issue."),
    ("PQC-EXC-002", "amarillo", "alertas",
     "Una excepción aprobada ya venció (o su fecha de vencimiento no se entiende).",
     "An approved exception has expired (or its expiry date cannot be read).",
     "Ya no oculta el hallazgo: vuelve a contar en el semáforo.",
     "It no longer hides the finding: it counts again in the traffic light.",
     "Renueva la excepción en excepciones.json o resuelve el tema.",
     "Renew the exception in excepciones.json or resolve the issue."),
    ("PQC-POL-001", "amarillo", "alertas",
     "Se acerca el plazo de tu política para una familia de criptografía clásica.",
     "The deadline in your policy for a classical cryptography family is getting close.",
     "Tu política (o la plantilla elegida, que es solo una guía) pone una fecha para dejar RSA, curvas elípticas o DH, y falta poco o ya pasó.",
     "Your policy (or the chosen template, which is only a guide) sets a date to move off RSA, elliptic curves or DH, and it is near or has passed.",
     "Planea el cambio a ML-KEM / ML-DSA / SLH-DSA, o ajusta la fecha en `migrando` de tu política si ya hay un plan aprobado.",
     "Plan the move to ML-KEM / ML-DSA / SLH-DSA, or adjust the date under `migrando` in your policy if a plan is already approved."),
    ("PQC-POL-002", "amarillo", "alertas",
     "Ya pasó el plazo de tu política para una familia de criptografía clásica (con --fallar-ya sale en rojo).",
     "The deadline in your policy for a classical cryptography family has passed (with --fallar-ya it is red).",
     "Quedan hallazgos de esa familia después de la fecha que tu política puso para dejarla.",
     "Findings of that family remain after the date your policy set to leave it.",
     "Cambia lo que queda a ML-KEM / ML-DSA / SLH-DSA o, si el responsable aprueba más tiempo, actualiza la fecha en `migrando`.",
     "Move what remains to ML-KEM / ML-DSA / SLH-DSA or, if the owner approves more time, update the date under `migrando`."),
    ("PQC-POL-003", "rojo", "alertas",
     "Hay hallazgos por debajo de los mínimos de tu política (solo con --fallar-ya).",
     "There are findings below your policy minimums (only with --fallar-ya).",
     "Una llave o protocolo no llega al mínimo que escribiste en tepantli-politica.yml.",
     "A key or protocol does not reach the minimum you wrote in tepantli-politica.yml.",
     "Sube la llave o el protocolo al mínimo, o cambia el mínimo en la política si lo decide tu responsable.",
     "Raise the key or protocol to the minimum, or change the minimum in the policy if your owner decides so."),
    ("PQC-HIST-001", "rojo", "alertas",
     "El dominio perdió el ML-KEM híbrido que tenía antes.", "The domain lost the hybrid ML-KEM it had before.",
     "Algo en la configuración retrocedió.", "Something in the configuration went backwards.",
     "Revisa el último cambio de TLS y vuelve a activar el grupo híbrido.",
     "Review the last TLS change and re-enable the hybrid group."),
    ("PQC-HIST-002", "rojo", "alertas",
     "El dominio bajó de versión de TLS.", "The domain dropped to an older TLS version.",
     "Una versión menor es menos segura.", "A lower version is less secure.",
     "Revisa la configuración del servidor.", "Review the server configuration."),
    ("PQC-HIST-003", "rojo", "alertas",
     "El dominio cambió a una firma o llave más débil.", "The domain moved to a weaker signature or key.",
     "Es un retroceso frente al escaneo anterior.", "It is a regression from the previous scan.",
     "Revisa el certificado instalado.", "Review the installed certificate."),
    ("PQC-HIST-004", "amarillo", "alertas",
     "El semáforo del dominio empeoró.", "The domain's traffic light got worse.",
     "Comparado con el escaneo anterior hay más riesgo.", "There is more risk than in the previous scan.",
     "Mira qué cambió con el historial.", "Check what changed using the history."),
    ("PQC-TLS-VER-001", "rojo", "tls",
     "El servidor negocia SSLv3, TLS 1.0 o TLS 1.1.", "The server negotiates SSLv3, TLS 1.0 or TLS 1.1.",
     "Son versiones obsoletas y rotas hoy.", "These are obsolete versions, already broken today.",
     "Desactiva TLS 1.0/1.1 y activa TLS 1.3 (y 1.2 como respaldo).",
     "Disable TLS 1.0/1.1 and enable TLS 1.3 (with 1.2 as fallback)."),
    ("PQC-TLS-VER-002", "rojo", "tls",
     "El servidor negocia TLS 1.2.", "The server negotiates TLS 1.2.",
     "No tiene intercambio postcuántico: lo que se cifra hoy podría descifrarse en el futuro.",
     "It has no post-quantum key exchange: what is encrypted today could be decrypted in the future.",
     "Activa TLS 1.3 con un grupo híbrido (X25519MLKEM768) en tu servidor o CDN.",
     "Enable TLS 1.3 with a hybrid group (X25519MLKEM768) on your server or CDN."),
    ("PQC-TLS-VER-003", "rojo", "tls",
     "El servidor acepta TLS 1.0 o 1.1 aunque negocie algo mejor (con `--versiones`).",
     "The server accepts TLS 1.0 or 1.1 even if it negotiates something better (with `--versiones`).",
     "Un atacante puede forzar la versión vieja.", "An attacker can force the old version.",
     "Desactiva TLS 1.0 y 1.1 en el servidor; deja TLS 1.2 y 1.3.",
     "Disable TLS 1.0 and 1.1 on the server; keep TLS 1.2 and 1.3."),
    ("PQC-TLS-VER-004", "amarillo", "tls",
     "No se pudo comprobar si el servidor acepta TLS 1.0 o 1.1.",
     "Could not check whether the server accepts TLS 1.0 or 1.1.",
     "Sin comprobarlo no se sabe si hay una versión vieja activa.",
     "Without checking, it is unknown whether an old version is active.",
     "Compruébalo con `openssl s_client` u otra herramienta.", "Check it with `openssl s_client` or another tool."),
    ("PQC-TLS-VER-005", "verde", "tls",
     "El servidor rechaza TLS 1.0 y 1.1.", "The server rejects TLS 1.0 and 1.1.",
     "Las versiones rotas ya están apagadas.", "The broken versions are already off.",
     "Nada que hacer.", "Nothing to do."),
    ("PQC-TLS-KEX-001", "verde", "tls",
     "TLS 1.3 con un grupo postcuántico (X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024 o MLKEM puro).", "TLS 1.3 with a post-quantum group (X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024 or pure MLKEM).",
     "Ya protege contra «guardar ahora, descifrar después».",
     "It already protects against \"harvest now, decrypt later\".",
     "Nada que hacer.", "Nothing to do."),
    ("PQC-TLS-KEX-002", "rojo", "tls",
     "TLS 1.3 sin intercambio postcuántico: el servidor no aceptó ningún grupo ML-KEM.",
     "TLS 1.3 without post-quantum key exchange: the server accepted no ML-KEM group.",
     "El tráfico de hoy podría descifrarse en el futuro.", "Today's traffic could be decrypted in the future.",
     "Actualiza OpenSSL a 3.5 o superior (o tu CDN/balanceador) y activa el grupo X25519MLKEM768.",
     "Upgrade to OpenSSL 3.5+ (or your CDN/load balancer) and enable X25519MLKEM768."),
    ("PQC-TLS-KEX-003", "amarillo", "tls",
     "No se pudo comprobar el intercambio híbrido.", "Could not verify the hybrid key exchange.",
     "No se sabe si el servidor está protegido.", "It is unknown whether the server is protected.",
     "Vuelve a correr el escaneo; si persiste, revisa con `openssl s_client -groups X25519MLKEM768`.",
     "Run the scan again; if it persists, check with `openssl s_client -groups X25519MLKEM768`."),
    ("PQC-TLS-PLANO-001", "rojo", "tls",
     "El servicio (PostgreSQL, MySQL/MariaDB o LDAP) no acepta TLS: texto plano.",
     "The service (PostgreSQL, MySQL/MariaDB or LDAP) does not accept TLS: plain text.",
     "Los datos y las contraseñas viajarían sin cifrar por la red.",
     "Data and passwords would travel unencrypted over the network.",
     "Activa TLS en el servicio (PostgreSQL `ssl = on`; MySQL/MariaDB certificado y `require_secure_transport`; "
     "LDAP StartTLS o ldaps://) y vuelve a revisar.",
     "Enable TLS on the service (PostgreSQL `ssl = on`; MySQL/MariaDB certificate and `require_secure_transport`; "
     "LDAP StartTLS or ldaps://) and scan again."),
    ("PQC-TLS-RDP-001", "rojo", "tls",
     "El escritorio remoto (RDP) solo acepta \"Standard RDP Security\": no usa TLS.",
     "Remote desktop (RDP) only accepts \"Standard RDP Security\": no TLS.",
     "Esa seguridad vieja de RDP usa RC4 y RSA y no comprueba bien al servidor: alguien en medio podría ver la "
     "sesión o robar la contraseña.",
     "That old RDP security uses RC4 and RSA and does not properly verify the server: someone in the middle "
     "could see the session or steal the password.",
     "Exige TLS y NLA en el servidor Windows (capa \"SSL\" o \"Negociar\" con certificado) y no dejes RDP abierto "
     "a internet (VPN o puerta de enlace).",
     "Require TLS and NLA on the Windows server (\"SSL\" or \"Negotiate\" layer with a certificate) and do not "
     "leave RDP open to the internet (VPN or gateway)."),
    ("PQC-TLS-FTP-001", "rojo", "tls",
     "El servidor FTP no acepta AUTH TLS: texto plano.",
     "The FTP server does not accept AUTH TLS: plain text.",
     "El usuario, la contraseña y los archivos viajarían sin cifrar por la red.",
     "User name, password and files would travel unencrypted over the network.",
     "Activa FTPS (AUTH TLS, RFC 4217) con certificado y exige TLS para entrar, o cambia a SFTP (sobre SSH).",
     "Enable FTPS (AUTH TLS, RFC 4217) with a certificate and require TLS to log in, or move to SFTP (over SSH)."),
    ("PQC-TLS-ALPN-001", "amarillo", "tls",
     "Un servidor gRPC no aceptó el protocolo de aplicación h2 (ALPN).",
     "A gRPC server did not accept the h2 application protocol (ALPN).",
     "Un cliente gRPC no podría usar ese puerto: puede que no sea un servidor gRPC o que su TLS esté mal configurado. Su TLS se revisa igual, sin ALPN.",
     "A gRPC client could not use that port: it may not be a gRPC server or its TLS may be misconfigured. Its TLS is still checked, without ALPN.",
     "Comprueba que el puerto sea el del servicio gRPC (HTTP/2 sobre TLS) y que anuncie `h2` en ALPN; si es otro servicio, revísalo con su tipo correcto.",
     "Check the port is the gRPC service (HTTP/2 over TLS) and that it advertises `h2` in ALPN; if it is another service, scan it with its right type."),
    ("PQC-CAP-001", "amarillo", "tls",
     "La captura de red está cortada o dañada.", "The network capture is truncated or damaged.",
     "Solo se revisó lo que se pudo leer; pueden faltar servidores.",
     "Only what could be read was checked; servers may be missing.",
     "Vuelve a capturar el tráfico (por ejemplo con tcpdump -w) y revisa el archivo completo.",
     "Capture the traffic again (for example with tcpdump -w) and scan the complete file."),
    ("PQC-CAP-002", "amarillo", "tls",
     "No hay un saludo TLS o SSH completo en la captura.", "No complete TLS or SSH handshake in the capture.",
     "Puede que la captura empiece a mitad de las conexiones o no traiga TLS/SSH.",
     "The capture may start mid-connection or contain no TLS/SSH.",
     "Captura desde el inicio de las conexiones (con el saludo) y sin filtrar por contenido.",
     "Capture from the start of the connections (handshake included)."),
    ("PQC-RED-CONN-001", "amarillo", "tls",
     "No se pudo conectar al servidor (TLS o SSH).", "Could not connect to the server (TLS or SSH).",
     "Ese servidor no se revisó.", "That server was not checked.",
     "Revisa el nombre, el puerto y el firewall, y vuelve a correr el escaneo.",
     "Check the host name, port and firewall, then run the scan again."),
    ("PQC-PERFIL-001", "amarillo", "tls",
     "El servidor no cumple un campo del perfil TLS (moderno o intermedio) con `pqc-scan politica`.",
     "The server does not meet a field of the TLS profile (modern or intermediate) with `pqc-scan politica`.",
     "El perfil es una vara de medir conocida; salirse de ella deja fuera la configuración recomendada.",
     "The profile is a well-known yardstick; falling outside it means the recommended configuration is not in place.",
     "Cambia la configuración TLS del servidor para acercarla al perfil (`pqc-scan arreglar tls` la propone en una copia).",
     "Change the server's TLS configuration to match the profile (`pqc-scan arreglar tls` proposes it in a copy)."),
    ("PQC-PERFIL-002", "rojo", "tls",
     "El servidor acepta algo roto hoy frente al perfil TLS (TLS 1.0/1.1 o una llave de certificado demasiado corta).",
     "The server accepts something broken today against the TLS profile (TLS 1.0/1.1 or a too-short certificate key).",
     "No es solo estilo: es una debilidad actual.", "It is not just style: it is a weakness today.",
     "Desactiva esa versión o cambia el certificado y vuelve a comparar.",
     "Disable that version or replace the certificate and compare again."),
    ("PQC-PERFIL-GRIS-001", "amarillo", "tls",
     "Un campo del perfil TLS no se pudo confirmar (estado gris, código de salida 3).",
     "A field of the TLS profile could not be confirmed (grey state, exit code 3).",
     "Sin confirmarlo no se puede decir que cumple; nunca cuenta como arreglado.",
     "Without confirming it, it cannot be said to meet the profile; it never counts as fixed.",
     "Vuelve a correr la comparación; revisa el nombre, el puerto y el firewall.",
     "Run the comparison again; check the host name, port and firewall."),
    ("PQC-CERT-PQ-001", "verde", "certificados",
     "Credencial digital firmada con ML-DSA o SLH-DSA.", "Certificate signed with ML-DSA or SLH-DSA.",
     "Ya es una firma postcuántica de NIST.", "It is already a NIST post-quantum signature.",
     "Nada que hacer. Verifica que tus clientes y tu autoridad lo soporten.",
     "Nothing to do. Check that your clients and CA support it."),
    ("PQC-CERT-PQ-002", "verde", "certificados",
     "Credencial digital con llave pública ML-KEM (FIPS 203).", "Certificate with an ML-KEM (FIPS 203) public key.",
     "Es una llave postcuántica de NIST para intercambio de llaves.", "It is a NIST post-quantum key-establishment key.",
     "Nada que hacer. Verifica que tus clientes y tu autoridad lo soporten.",
     "Nothing to do. Check that your clients and CA support it."),
    ("PQC-CERT-PQ-004", "verde", "certificados",
     "Llave pública ML-DSA, SLH-DSA o ML-KEM guardada en un archivo (PEM o DER).",
     "ML-DSA, SLH-DSA or ML-KEM public key stored in a file (PEM or DER).",
     "Ya es una llave postcuántica de NIST.", "It is already a NIST post-quantum key.",
     "Nada que hacer. Verifica que tus clientes y tu autoridad lo soporten.",
     "Nothing to do. Check that your clients and CA support it."),
    ("PQC-CERT-PQ-003", "amarillo", "certificados",
     "Credencial con llave postcuántica firmada con un algoritmo clásico.",
     "Certificate with a post-quantum key signed with a classical algorithm.",
     "Quien controle la firma clásica del emisor podría falsificarla.",
     "Whoever controls the issuer's classical signature could forge it.",
     "Pide a tu autoridad que firme con ML-DSA o SLH-DSA, o usa una raíz postcuántica.",
     "Ask your CA to sign with ML-DSA or SLH-DSA, or use a post-quantum root."),
    ("PQC-CERT-CADENA-001", "amarillo", "certificados",
     "Cadena de certificados con hoja postcuántica y raíz clásica.",
     "Certificate chain with a post-quantum leaf and a classical root.",
     "La cadena es tan fuerte como su eslabón más débil.", "The chain is as strong as its weakest link.",
     "Pide una jerarquía completa ML-DSA/SLH-DSA o mantén la clásica solo mientras migras.",
     "Ask for a full ML-DSA/SLH-DSA hierarchy or keep the classical one only while you migrate."),
    ("PQC-CERT-CADENA-002", "amarillo", "certificados",
     "Cadena de certificados con hoja clásica y raíz postcuántica.",
     "Certificate chain with a classical leaf and a post-quantum root.",
     "La hoja sigue siendo falsificable con una computadora cuántica.",
     "The leaf can still be forged by a quantum computer.",
     "Renueva la hoja con una llave ML-DSA o SLH-DSA cuando tu autoridad la emita.",
     "Renew the leaf with an ML-DSA or SLH-DSA key once your CA issues it."),
    ("PQC-CERT-000", "amarillo", "certificados",
     "No se pudo identificar o leer la llave de la credencial digital.",
     "Could not identify or read the certificate's public key.",
     "Sin saber el algoritmo no se puede evaluar el riesgo.", "Without the algorithm, the risk cannot be assessed.",
     "Revísala a mano con `openssl x509 -text -noout`.", "Inspect it manually with `openssl x509 -text -noout`."),
    ("PQC-CERT-RSA-001", "rojo/amarillo", "certificados",
     "La llave de la credencial digital es RSA (amarillo: firma; rojo si es de menos de 2048 bits).",
     "The certificate key is RSA (yellow: it signs; red if under 2048 bits).",
     "Una computadora cuántica podría falsificar esta identidad.", "A quantum computer could forge this identity.",
     "Cuando tu autoridad emita credenciales ML-DSA o SLH-DSA, cámbialas; mientras, renueva con una llave de buen tamaño.",
     "Switch to ML-DSA or SLH-DSA certificates once your CA issues them; meanwhile renew with a strong key."),
    ("PQC-CERT-EC-001", "amarillo", "certificados",
     "La llave de la credencial digital es de curvas elípticas (ECDSA).",
     "The certificate key is elliptic-curve (ECDSA).",
     "Una computadora cuántica podría falsificar esta identidad.", "A quantum computer could forge this identity.",
     "Cuando tu autoridad emita credenciales ML-DSA o SLH-DSA, cámbialas; mientras, renueva con una llave de buen tamaño.",
     "Switch to ML-DSA or SLH-DSA certificates once your CA issues them; meanwhile renew with a strong key."),
    ("PQC-CERT-ED-001", "amarillo", "certificados",
     "La llave de la credencial digital es Ed25519 o Ed448.", "The certificate key is Ed25519 or Ed448.",
     "Es moderna, pero una computadora cuántica podría falsificarla.",
     "It is modern, but a quantum computer could forge it.",
     "Cuando tu autoridad emita credenciales ML-DSA o SLH-DSA, cámbialas.",
     "Switch to ML-DSA or SLH-DSA certificates once your CA issues them."),
    ("PQC-CERT-DSA-001", "rojo", "certificados",
     "La llave de la credencial digital es DSA.", "The certificate key is DSA.",
     "DSA está en desuso y una computadora cuántica podría falsificarla.",
     "DSA is deprecated and a quantum computer could forge it.",
     "Renueva con una llave de buen tamaño y planea el paso a ML-DSA.",
     "Renew with a strong key and plan the move to ML-DSA."),
    ("PQC-CERT-HASH-001", "rojo", "certificados",
     "La credencial digital está firmada con SHA-1 o MD5.", "The certificate is signed with SHA-1 or MD5.",
     "Esas huellas ya están rotas hoy.", "Those hashes are already broken today.",
     "Renueva la credencial con firma SHA-256 o mejor.", "Reissue the certificate with a SHA-256 (or better) signature."),
    ("PQC-SSH-KEX-001", "verde", "ssh",
     "El servidor SSH ofrece intercambio postcuántico híbrido.",
     "The SSH server offers hybrid post-quantum key exchange.",
     "Ya protege las sesiones nuevas.", "It already protects new sessions.",
     "Nada que hacer. Asegura que sea el primero de la lista.", "Nothing to do. Make sure it is first in the list."),
    ("PQC-SSH-KEX-002", "rojo", "ssh",
     "El servidor SSH solo ofrece intercambios de llaves clásicos.",
     "The SSH server only offers classical key exchanges.",
     "Lo que se intercambia hoy podría descifrarse en el futuro.",
     "What is exchanged today could be decrypted in the future.",
     "Actualiza OpenSSH a 9.0+ (sntrup761x25519) o a 9.9+ (mlkem768x25519-sha256; es el predeterminado desde 10.0) y ponlo primero en KexAlgorithms.",
     "Upgrade OpenSSH to 9.0+ (sntrup761x25519) or 9.9+ (mlkem768x25519-sha256, the default since 10.0)."),
    ("PQC-SSH-HOSTKEY-001", "rojo/amarillo", "ssh",
     "La llave del servidor SSH usa firmas no postcuánticas (RSA, ECDSA, Ed25519, DSA): amarillo; rojo con ssh-rsa (SHA-1) o ssh-dss.",
     "The SSH host key uses non post-quantum signatures (RSA, ECDSA, Ed25519, DSA): yellow; red with ssh-rsa (SHA-1) or ssh-dss.",
     "Una computadora cuántica podría falsificar al servidor; ssh-rsa y ssh-dss ya son débiles hoy.",
     "A quantum computer could impersonate the server; ssh-rsa and ssh-dss are already weak today.",
     "Usa ed25519 o RSA 3072+ por ahora y vigila cuándo OpenSSH soporte firmas postcuánticas.",
     "Use ed25519 or RSA 3072+ for now and watch for OpenSSH post-quantum host keys."),
    ("PQC-SSH-HOSTKEY-002", "verde", "ssh",
     "El servidor SSH ofrece una llave de host con firma postcuántica híbrida (ssh-mldsa44-ed25519, OpenSSH 10.6+).",
     "The SSH server offers a hybrid post-quantum host key signature (ssh-mldsa44-ed25519, OpenSSH 10.6+).",
     "Ya es postcuántica.", "It is already post-quantum.", "Nada que hacer.", "Nothing to do."),
    ("PQC-SSH-HOSTKEY-003", "amarillo", "ssh",
     "El servidor SSH ofrece intercambio híbrido pero solo llaves de host clásicas.",
     "The SSH server offers hybrid key exchange but only classical host keys.",
     "El intercambio queda protegido, pero la autenticación del servidor no.",
     "The exchange is protected, but server authentication is not.",
     "Con OpenSSH 10.6+ agrega una llave mldsa44-ed25519 (la generas tú), conserva la clásica y avisa a tus clientes (known_hosts).",
     "With OpenSSH 10.6+ add an mldsa44-ed25519 host key (you generate it), keep the classical one and tell your clients (known_hosts)."),
    ("PQC-SSH-HOSTKEY-004", "rojo", "ssh",
     "Tu archivo known_hosts guarda llaves de servidores SSH tipo ssh-rsa o ssh-dss (revisado sin conectarse).",
     "Your known_hosts file holds SSH server keys of type ssh-rsa or ssh-dss (checked without connecting).",
     "Son firmas no postcuánticas; ssh-dss ya es débil hoy.", "They are non post-quantum signatures; ssh-dss is already weak today.",
     "Pide a quien administra esos servidores una llave de host nueva (ed25519 por ahora; con OpenSSH 10.6+ mldsa44-ed25519) y actualiza tu known_hosts.",
     "Ask whoever runs those servers for a new host key (ed25519 for now; mldsa44-ed25519 with OpenSSH 10.6+) and update your known_hosts."),
    ("PQC-SSH-HOSTKEY-005", "amarillo", "ssh",
     "Tu archivo known_hosts guarda llaves de servidores SSH clásicas (ecdsa, ed25519, llaves de seguridad) (revisado sin conectarse).",
     "Your known_hosts file holds classical SSH server keys (ecdsa, ed25519, security keys) (checked without connecting).",
     "Son modernas hoy, pero una computadora cuántica podría falsificar al servidor.",
     "They are modern today, but a quantum computer could impersonate the server.",
     "No urge. Cuando tus servidores usen OpenSSH 10.6+, pide una llave mldsa44-ed25519 junto a la clásica y actualiza tu known_hosts.",
     "No rush. When your servers run OpenSSH 10.6+, ask for an mldsa44-ed25519 key next to the classical one and update your known_hosts."),
    ("PQC-SSH-HOSTKEY-006", "verde", "ssh",
     "Tu archivo known_hosts ya guarda llaves de servidores SSH con firma postcuántica (revisado sin conectarse).",
     "Your known_hosts file already holds SSH server keys with a post-quantum signature (checked without connecting).",
     "Ya es postcuántica.", "It is already post-quantum.", "Nada que hacer.", "Nothing to do."),
    ("PQC-K8S-001", "rojo/amarillo", "tls",
     "Tu kubeconfig tiene un cluster con insecure-skip-tls-verify: true (revisado sin conectarse). Amarillo solo si el servidor es localhost/127.0.0.0/8/::1 literal y sin proxy-url; rojo en todo lo demás.",
     "Your kubeconfig has a cluster with insecure-skip-tls-verify: true (checked without connecting). Yellow only if the server is literal localhost/127.0.0.0/8/::1 with no proxy-url; red otherwise.",
     "kubectl no comprueba el certificado del servidor: alguien en medio podría hacerse pasar por el cluster.",
     "kubectl does not check the server certificate: someone in the middle could impersonate the cluster.",
     "Quita esa línea y pon la CA del cluster en certificate-authority o certificate-authority-data.",
     "Remove that line and put the cluster CA in certificate-authority or certificate-authority-data."),
    ("PQC-ALERTA-VENCIDO", "rojo", "alertas",
     "Una credencial digital ya venció.", "A certificate has already expired.",
     "El sitio deja de abrir o de ser confiable para los clientes.", "The site stops opening or being trusted by customers.",
     "Renueva la credencial antes de la fecha (idealmente con renovación automática).",
     "Renew the certificate before the deadline (ideally with auto-renewal)."),
    ("PQC-ALERTA-VENCE", "rojo/amarillo", "alertas",
     "Una credencial digital vence pronto (rojo: menos de 30 días; amarillo: menos de 60).",
     "A certificate expires soon (red: under 30 days; yellow: under 60).",
     "Si vence, el sitio deja de abrir para los clientes.", "If it expires, the site stops opening for customers.",
     "Renueva la credencial antes de la fecha (idealmente con renovación automática).",
     "Renew the certificate before the deadline (ideally with auto-renewal)."),
    ("PQC-ALERTA-NUEVO", "rojo", "alertas",
     "Un algoritmo vulnerable aparece y no estaba en la revisión anterior (con `--anterior`).",
     "A vulnerable algorithm appears that was not in the previous scan (with `--anterior`).",
     "Algo cambió desde la última revisión.", "Something changed since the last scan.",
     "Revisa qué cambió (renovación, despliegue nuevo) y corrige el hallazgo original.",
     "Check what changed (renewal, new deployment) and fix the original finding."),
    ("PQC-PROV-001", "rojo/amarillo/verde", "proveedores",
     "Un proveedor conocido (PAC, banco, correo, hosting, nube…) aparece en el código, las dependencias o los servidores.",
     "A known provider (e-invoicing, bank, email, hosting, cloud…) appears in the code, dependencies or servers.",
     "Su plan postcuántico no depende solo de ti: verde si ya está listo, amarillo si viene en camino o no hay cripto vieja ligada, rojo si hay cripto vieja ligada y sin plan.",
     "Its post-quantum plan does not depend only on you: green if ready, yellow if on its way or no old cryptography is tied to it, red if old cryptography is tied to it and it has no plan.",
     "Pídele al proveedor su plan y fecha (ML-KEM / ML-DSA); activa la opción postcuántica si ya la ofrece.",
     "Ask the provider for its plan and date (ML-KEM / ML-DSA); turn on the post-quantum option if it already offers it."),
]


_FAM_QUE = {
    "RSA": ("Uso de RSA", "RSA usage"), "ECC": ("Curvas elípticas", "Elliptic curves"),
    "DH": ("Diffie-Hellman clásico", "Classic Diffie-Hellman"), "DSA": ("Firma DSA", "DSA signature"),
    "SHA1": ("Huella SHA-1", "SHA-1 hash"), "MD5": ("Huella MD5", "MD5 hash"),
    "MD4": ("Huella MD2 o MD4", "MD2 or MD4 hash"),
    "TLS": ("Protocolo TLS/SSL", "TLS/SSL protocol"), "PEM": ("Llave o credencial en formato PEM", "Key or certificate in PEM format"),
    "PQ": ("Criptografía postcuántica", "Post-quantum cryptography"), "NUBE": ("Política TLS en la nube", "Cloud TLS policy"),
    "SIM": ("Cifrado simétrico débil", "Weak symmetric cipher"), "ECB": ("Modo de cifrado ECB", "ECB cipher mode"),
}


class _Marca(dict):
    def __missing__(self, k):
        return "<" + k + ">"


# Reglas de infraestructura como código: (id, nivel, clave del texto en iac.T, qué detecta ES, EN)
_IAC = [
    ("PQC-IAC-001", "rojo", "PROTO_VIEJO", "Servidor web o balanceador que permite SSLv2/SSLv3/TLS 1.0/1.1",
     "Web server or load balancer that allows SSLv2/SSLv3/TLS 1.0/1.1"),
    ("PQC-IAC-002", "rojo", "GRUPOS_SIN_PQ", "Grupos o curvas de TLS fijados sin ningún grupo ML-KEM",
     "TLS groups/curves set without any ML-KEM group"),
    ("PQC-IAC-003", "rojo", "SIN_GRUPO", "Configuración TLS sin ningún grupo ML-KEM visible",
     "TLS configuration with no visible ML-KEM group"),
    ("PQC-IAC-004", "verde", "GRUPO_PQ", "Configuración TLS con un grupo ML-KEM (híbrido o puro)",
     "TLS configuration with an ML-KEM group (hybrid or pure)"),
    ("PQC-IAC-005", "rojo", "CIFRADO_DEBIL", "Cifrados débiles permitidos (RC4, 3DES, NULL, EXPORT…)",
     "Weak ciphers allowed (RC4, 3DES, NULL, EXPORT…)"),
    ("PQC-IAC-006", "rojo", "SSH_KEX_SIN_PQ", "sshd/ssh_config con intercambio de llaves sin híbrido",
     "sshd/ssh_config key exchange without a hybrid"),
    ("PQC-IAC-007", "rojo", "SSH_KEX_DEBIL", "sshd/ssh_config con intercambio Diffie-Hellman débil (SHA-1)",
     "sshd/ssh_config with a weak (SHA-1) Diffie-Hellman key exchange"),
    ("PQC-IAC-008", "verde", "SSH_KEX_PQ", "sshd/ssh_config con intercambio postcuántico",
     "sshd/ssh_config with post-quantum key exchange"),
    ("PQC-IAC-009", "rojo", "SSH_FIRMA", "sshd/ssh_config que acepta firmas ssh-rsa o ssh-dss",
     "sshd/ssh_config that accepts ssh-rsa or ssh-dss signatures"),
    ("PQC-IAC-017", "verde", "SSH_HOSTKEY_PQ", "sshd/ssh_config con llave de host híbrida (mldsa44-ed25519)",
     "sshd/ssh_config with a hybrid host key (mldsa44-ed25519)"),
    ("PQC-IAC-018", "amarillo", "SSH_HOSTKEY_CLASICO", "sshd/ssh_config con llaves de host solo clásicas",
     "sshd/ssh_config with classical-only host keys"),
    ("PQC-IAC-010", "rojo/amarillo", "CERT_CLASICO", "Certificado de cert-manager (Kubernetes) con RSA o curvas",
     "cert-manager (Kubernetes) certificate with RSA or curves"),
    ("PQC-IAC-011", "rojo/amarillo", "CERT_CLASICO", "Certificado de ACM (AWS) con RSA o curvas",
     "ACM (AWS) certificate with RSA or curves"),
    ("PQC-IAC-012", "rojo/amarillo", "CERT_CLASICO", "Llave de Terraform (tls_private_key) con RSA o curvas",
     "Terraform key (tls_private_key) with RSA or curves"),
    ("PQC-IAC-013", "rojo", "TLS_MIN_VIEJO", "TLS mínimo viejo en Azure o Google Cloud",
     "Old minimum TLS version on Azure or Google Cloud"),
    ("PQC-IAC-014", "rojo", "AZURE_12", "TLS mínimo 1.2 en Azure (sin confirmar intercambio postcuántico)",
     "Azure minimum TLS 1.2 (post-quantum exchange not confirmed)"),
    ("PQC-IAC-015", "amarillo", "GCP_PERFIL", "Perfil de TLS COMPATIBLE en Google Cloud",
     "COMPATIBLE TLS profile on Google Cloud"),
    ("PQC-IAC-016", "rojo", "GCP_DEFERRED", "Intercambio postcuántico diferido en Google Cloud",
     "Deferred post-quantum key exchange on Google Cloud"),
]

# Malla de servicios y proxys (codigo/malla.py): (id, nivel, clave del texto en malla.T, qué detecta ES, EN)
_MALLA = [
    ("PQC-MALLA-001", "rojo", "MTLS_DISABLE", "Istio: PeerAuthentication con mtls.mode DISABLE", "Istio: PeerAuthentication with mtls.mode DISABLE"),
    ("PQC-MALLA-002", "amarillo", "MTLS_PERMISSIVE", "Istio: PeerAuthentication con mtls.mode PERMISSIVE", "Istio: PeerAuthentication with mtls.mode PERMISSIVE"),
    ("PQC-MALLA-003", "rojo", "DR_DISABLE", "Istio: DestinationRule con tls.mode DISABLE", "Istio: DestinationRule with tls.mode DISABLE"),
    ("PQC-MALLA-004", "rojo", "PROTO_VIEJO", "Istio: minProtocolVersion en TLSV1_0/TLSV1_1 (Gateway)", "Istio: minProtocolVersion at TLSV1_0/TLSV1_1 (Gateway)"),
    ("PQC-MALLA-005", "amarillo", "AUTO_MTLS_OFF", "Istio: meshConfig enableAutoMtls en false", "Istio: meshConfig enableAutoMtls set to false"),
    ("PQC-MALLA-008", "verde", "ISTIO_PQC", "Istio: `COMPLIANCE_POLICY` en `pqc` (TLS 1.3 y X25519MLKEM768, desde Istio 1.27)", "Istio: `COMPLIANCE_POLICY` set to `pqc` (TLS 1.3 and X25519MLKEM768, since Istio 1.27)"),
    ("PQC-MALLA-010", "rojo", "PROTO_VIEJO", "Envoy y Consul: tls_minimum_protocol_version o `TLS.*.TLSMinVersion` en TLSv1_0/TLSv1_1", "Envoy and Consul: tls_minimum_protocol_version or `TLS.*.TLSMinVersion` at TLSv1_0/TLSv1_1"),
    ("PQC-MALLA-011", "rojo", "PROTO_MAXIMO", "Envoy, Istio (Gateway `maxProtocolVersion`) y Consul (`TLSMaxVersion`): máximo de TLS sin TLS 1.3", "Envoy, Istio (Gateway `maxProtocolVersion`) and Consul (`TLSMaxVersion`): TLS maximum below TLS 1.3"),
    ("PQC-MALLA-012", "rojo", "CURVAS_SIN_PQ", "Envoy, Istio (`meshConfig.tlsDefaults`, Gateway) y Consul (config entry `mesh`): `ecdhCurves`/`ecdh_curves` sin grupo ML-KEM", "Envoy, Istio (`meshConfig.tlsDefaults`, Gateway) and Consul (`mesh` config entry): `ecdhCurves`/`ecdh_curves` without an ML-KEM group"),
    ("PQC-MALLA-014", "amarillo", "CIFRADOS_DEBILES", "Istio (`cipherSuites`) y Consul (`CipherSuites`): lista con cifrados débiles (CBC con SHA-1, 3DES, RC4, NULL)", "Istio (`cipherSuites`) and Consul (`CipherSuites`): list with weak ciphers (CBC with SHA-1, 3DES, RC4, NULL)"),
    ("PQC-MALLA-013", "verde", "GRUPO_PQ", "Envoy, Istio y Consul: `ecdhCurves`/`ecdh_curves` con grupo híbrido ML-KEM", "Envoy, Istio and Consul: `ecdhCurves`/`ecdh_curves` with a hybrid ML-KEM group"),
    ("PQC-MALLA-020", "amarillo", "LINKERD_FUERA", "Linkerd: linkerd.io/inject disabled", "Linkerd: linkerd.io/inject disabled"),
    ("PQC-MALLA-021", "amarillo", "LINKERD_SKIP", "Linkerd: skip-inbound/outbound-ports (puertos fuera del proxy)", "Linkerd: skip-inbound/outbound-ports (ports outside the proxy)"),
    ("PQC-MALLA-022", "amarillo", "LINKERD_ABIERTA", "Linkerd: NetworkAuthentication con 0.0.0.0/0", "Linkerd: NetworkAuthentication with 0.0.0.0/0"),
    ("PQC-MALLA-030", "rojo", "PROTO_VIEJO", "Traefik: tls.options minVersion en VersionTLS10/11", "Traefik: tls.options minVersion at VersionTLS10/11"),
    ("PQC-MALLA-031", "rojo", "CURVAS_SIN_PQ", "Traefik: curvePreferences sin grupo ML-KEM", "Traefik: curvePreferences without an ML-KEM group"),
    ("PQC-MALLA-032", "verde", "GRUPO_PQ", "Traefik: curvePreferences con grupo híbrido ML-KEM", "Traefik: curvePreferences with a hybrid ML-KEM group"),
    ("PQC-MALLA-033", "rojo", "PROTO_MAXIMO", "Traefik: maxVersion sin TLS 1.3", "Traefik: maxVersion below TLS 1.3"),
    ("PQC-MALLA-040", "amarillo", "CADDY_VIEJO", "Caddy: protocols con TLS 1.0/1.1 de mínimo (Caddy no lo acepta)", "Caddy: protocols with TLS 1.0/1.1 as the minimum (Caddy rejects it)"),
    ("PQC-MALLA-041", "rojo", "CURVAS_SIN_PQ", "Caddy: curves sin grupo ML-KEM", "Caddy: curves without an ML-KEM group"),
    ("PQC-MALLA-042", "verde", "GRUPO_PQ", "Caddy: curves con grupo híbrido ML-KEM", "Caddy: curves with a hybrid ML-KEM group"),
    ("PQC-MALLA-043", "rojo", "PROTO_MAXIMO", "Caddy: protocols con máximo TLS 1.2 o menor", "Caddy: protocols with a maximum of TLS 1.2 or lower"),
]

# Scripts y cuadernos (codigo/scripts.py): (id, nivel, clave del texto en scripts.T, qué detecta ES, EN)
_SCR = [
    ("PQC-SCR-001", "rojo", "RSA_GEN", "Script que genera una llave RSA (openssl genrsa, req -newkey rsa:N, genpkey RSA)",
     "Script that generates an RSA key (openssl genrsa, req -newkey rsa:N, genpkey RSA)"),
    ("PQC-SCR-002", "rojo", "EC_GEN", "Script que genera una llave de curva elíptica (openssl ecparam, genpkey EC, req -newkey ec)",
     "Script that generates an elliptic-curve key (openssl ecparam, genpkey EC, req -newkey ec)"),
    ("PQC-SCR-003", "amarillo", "SSH_RSA", "ssh-keygen -t rsa (llave SSH: firma; con -b menor de 2048 sale como PQC-RSA-002, rojo)", "ssh-keygen -t rsa (SSH key: signing; with -b under 2048 it shows as PQC-RSA-002, red)"),
    ("PQC-SCR-004", "rojo", "SSH_DSA", "ssh-keygen -t dsa", "ssh-keygen -t dsa"),
    ("PQC-SCR-005", "amarillo", "SSH_EC", "ssh-keygen -t ecdsa / ed25519 (curva elíptica)", "ssh-keygen -t ecdsa / ed25519 (elliptic curve)"),
    ("PQC-SCR-006", "verde", "SSH_PQ", "ssh-keygen -t mldsa44-ed25519 / mldsa87-p384 (firma híbrida con ML-DSA)", "ssh-keygen -t mldsa44-ed25519 / mldsa87-p384 (hybrid ML-DSA signature)"),
    ("PQC-SCR-010", "rojo", "SQL_SAL_DEBIL", "SQL: pgcrypto gen_salt('md5'), 'des' o 'xdes'", "SQL: pgcrypto gen_salt('md5'), 'des' or 'xdes'"),
    ("PQC-SCR-011", "amarillo", "SQL_DIGEST", "SQL: pgcrypto digest(..., 'md5' o 'sha1')", "SQL: pgcrypto digest(..., 'md5' or 'sha1')"),
]

# JWT en configuración (codigo/jwtcfg.py): (id, nivel, clave del texto en jwtcfg.T, qué detecta ES, EN)
_JWTC = [
    ("PQC-JWTC-001", "amarillo", "ALG_RSA", "Configuración: algoritmo de firma RS*/PS* (RSA)", "Configuration: RS*/PS* (RSA) signing algorithm"),
    ("PQC-JWTC-002", "amarillo", "ALG_EC", "Configuración: algoritmo de firma ES*/EdDSA (curvas elípticas)", "Configuration: ES*/EdDSA (elliptic-curve) signing algorithm"),
    ("PQC-JWTC-003", "rojo", "HS_CORTO", "Configuración: secreto HMAC literal de menos de 32 bytes (no se muestra)", "Configuration: literal HMAC secret under 32 bytes (never shown)"),
    ("PQC-JWTC-004", "rojo", "ALG_NONE", "Configuración: algoritmo de firma `none`", "Configuration: signing algorithm `none`"),
    ("PQC-JWTC-010", "rojo/amarillo", "JWKS_RSA", "JWKS con llave RSA (rojo si es de menos de 2048 bits o si cifra: `use: enc`)", "JWKS with an RSA key (red if under 2048 bits or if it encrypts: `use: enc`)"),
    ("PQC-JWTC-011", "rojo/amarillo", "JWKS_EC", "JWKS con llave EC u OKP (curva elíptica; rojo si cifra: `use: enc`)", "JWKS with an EC or OKP (elliptic curve) key (red if it encrypts: `use: enc`)"),
    ("PQC-JWTC-012", "rojo", "JWKS_PRIVADA", "JWKS con material privado o secreto (d, p, q, k...; no se muestra)", "JWKS carrying private or secret material (d, p, q, k...; never shown)"),
    ("PQC-JWTC-020", "amarillo", "KC_RSA", "Keycloak: proveedor de llaves RSA en la exportación", "Keycloak: RSA key provider in the export"),
    ("PQC-JWTC-021", "amarillo", "KC_EC", "Keycloak: proveedor de llaves ECDSA en la exportación", "Keycloak: ECDSA key provider in the export"),
    ("PQC-JWTC-022", "amarillo", "KC_DEFECTO", "Keycloak: exportación sin algoritmo explícito (RS256 por defecto, por confirmar)", "Keycloak: export without an explicit algorithm (RS256 by default, to be confirmed)"),
]

# Llaves en KMS (codigo/kms.py): (id, nivel, clave del texto en kms.T, qué detecta ES, EN)
_KMS = [
    ("PQC-KMS-001", "rojo/amarillo", "AWS_RSA", "AWS KMS: llave RSA_* (amarillo con KeyUsage SIGN_VERIFY; rojo con ENCRYPT_DECRYPT o sin uso escrito, porque AWS usa ENCRYPT_DECRYPT si no se dice)", "AWS KMS: RSA_* key (yellow with KeyUsage SIGN_VERIFY; red with ENCRYPT_DECRYPT or no usage written, because AWS uses ENCRYPT_DECRYPT when it is not given)"),
    ("PQC-KMS-002", "rojo/amarillo", "AWS_ECC", "AWS KMS: llave de curva elíptica (ECC_*, SM2; amarillo con SIGN_VERIFY, rojo con KEY_AGREEMENT, ENCRYPT_DECRYPT o sin uso escrito: AWS usa ENCRYPT_DECRYPT si no se dice)", "AWS KMS: elliptic-curve key (ECC_*, SM2; yellow with SIGN_VERIFY, red with KEY_AGREEMENT, ENCRYPT_DECRYPT or no usage written: AWS uses ENCRYPT_DECRYPT when it is not given)"),
    ("PQC-KMS-003", "verde", "AWS_PQ", "AWS KMS: llave postcuántica (ML_DSA_*, ML_KEM_*; ML_KEM_* en CloudFormation lleva un aviso informativo: su esquema aún no lo lista)", "AWS KMS: post-quantum key (ML_DSA_*, ML_KEM_*; ML_KEM_* in CloudFormation carries an informational notice: its schema does not list it yet)"),
    ("PQC-KMS-010", "rojo/amarillo", "GCP_RSA", "Google Cloud KMS: algoritmo RSA_* (RSA_SIGN_* amarillo, RSA_DECRYPT_* rojo)", "Google Cloud KMS: RSA_* algorithm (RSA_SIGN_* yellow, RSA_DECRYPT_* red)"),
    ("PQC-KMS-011", "amarillo", "GCP_EC", "Google Cloud KMS: algoritmo EC_SIGN_*", "Google Cloud KMS: EC_SIGN_* algorithm"),
    ("PQC-KMS-012", "verde", "GCP_PQ", "Google Cloud KMS: algoritmo postcuántico (ML_KEM_*, KEM_XWING, PQ_SIGN_*)", "Google Cloud KMS: post-quantum algorithm (ML_KEM_*, KEM_XWING, PQ_SIGN_*)"),
    ("PQC-KMS-020", "rojo/amarillo", "AZ_RSA", "Azure Key Vault: llave RSA/RSA-HSM (amarillo si key_opts solo firma; rojo si cifra o no se sabe)", "Azure Key Vault: RSA/RSA-HSM key (yellow if key_opts only sign; red if it encrypts or the use is unknown)"),
    ("PQC-KMS-021", "rojo/amarillo", "AZ_EC", "Azure Key Vault: llave EC/EC-HSM (amarillo si key_opts solo firma; rojo si no se sabe)", "Azure Key Vault: EC/EC-HSM key (yellow if key_opts only sign; red if the use is unknown)"),
]
# Azure en Bicep y ARM (codigo/azure_iac.py): (id, nivel, clave del texto en azure_iac.T, qué detecta ES, EN)
_AZ = [
    ("PQC-AZ-001", "rojo/amarillo", "AGW_VIEJA", "Application Gateway sslPolicy: policyName predefinido (AppGwSslPolicy20150501 y 20170401 rojo; 20170401S, 20220101 y 20220101S amarillo)", "Application Gateway sslPolicy: predefined policyName (AppGwSslPolicy20150501 and 20170401 red; 20170401S, 20220101 and 20220101S yellow)"),
    ("PQC-AZ-002", "rojo/amarillo", "AGW_MIN_VIEJO", "Application Gateway sslPolicy: minProtocolVersion TLSv1_0 o TLSv1_1 (rojo), TLSv1_2 o TLSv1_3 (amarillo)", "Application Gateway sslPolicy: minProtocolVersion TLSv1_0 or TLSv1_1 (red), TLSv1_2 or TLSv1_3 (yellow)"),
    ("PQC-AZ-010", "rojo/amarillo", "KVCERT_RSA", "Política de certificado de Key Vault (key_properties / keyProperties): RSA (rojo si key_size < 2048, amarillo si no)", "Key Vault certificate policy (key_properties / keyProperties): RSA (red if key_size < 2048, yellow otherwise)"),
    ("PQC-AZ-011", "amarillo", "KVCERT_EC", "Política de certificado de Key Vault: EC / EC-HSM (curva P-256, P-384, P-521, P-256K)", "Key Vault certificate policy: EC / EC-HSM (curve P-256, P-384, P-521, P-256K)"),
]
# VPN (codigo/vpn.py): (id, nivel, clave del texto en vpn.T, qué detecta ES, EN)
_VPN = [
    ("PQC-VPN-001", "rojo", "DH_DEBIL", "strongSwan: proposals/esp_proposals/ike/esp con grupo modp de menos de 2048 bits (modp768, modp1024, modp1536, modp1024s160)",
     "strongSwan: proposals/esp_proposals/ike/esp with a modp group under 2048 bits (modp768, modp1024, modp1536, modp1024s160)"),
    ("PQC-VPN-002", "rojo", "DH_MODP", "strongSwan: grupo modp de 2048 bits o más sin ML-KEM", "strongSwan: modp group of 2048 bits or more without ML-KEM"),
    ("PQC-VPN-003", "rojo", "DH_EC", "strongSwan: curva ecp, x25519 o x448 sin ML-KEM", "strongSwan: ecp, x25519 or x448 curve without ML-KEM"),
    ("PQC-VPN-004", "verde", "KE_PQ", "strongSwan: propuesta con ML-KEM (mlkem512/768/1024, con prefijo keX_)", "strongSwan: proposal with ML-KEM (mlkem512/768/1024, with keX_ prefix)"),
    ("PQC-VPN-010", "rojo", "OVPN_TLS_VIEJO", "OpenVPN: tls-version-min 1.0 o 1.1", "OpenVPN: tls-version-min 1.0 or 1.1"),
    ("PQC-VPN-011", "rojo", "OVPN_TLS_MAX", "OpenVPN: tls-version-max por debajo de TLS 1.3", "OpenVPN: tls-version-max below TLS 1.3"),
    ("PQC-VPN-012", "rojo", "OVPN_GRUPOS_SIN_PQ", "OpenVPN: tls-groups sin grupo ML-KEM", "OpenVPN: tls-groups without an ML-KEM group"),
    ("PQC-VPN-013", "verde", "OVPN_GRUPO_PQ", "OpenVPN: tls-groups con grupo ML-KEM", "OpenVPN: tls-groups with an ML-KEM group"),
    ("PQC-VPN-014", "rojo", "OVPN_CIFRADO", "OpenVPN: cipher/data-ciphers con BF-CBC o DES", "OpenVPN: cipher/data-ciphers with BF-CBC or DES"),
    ("PQC-VPN-015", "amarillo", "OVPN_AUTH_SHA1", "OpenVPN: auth SHA1", "OpenVPN: auth SHA1"),
    ("PQC-VPN-020", "rojo", "WG_SIN_PSK", "WireGuard: Curve25519 sin parte postcuántica estándar y sin PresharedKey en algún peer",
     "WireGuard: Curve25519 with no standard post-quantum part and no PresharedKey on some peer"),
    ("PQC-VPN-021", "amarillo", "WG_CON_PSK", "WireGuard (informativo): Curve25519 con PresharedKey en todos los peers (capa extra, no estándar postcuántico)",
     "WireGuard (informational): Curve25519 with PresharedKey on every peer (extra layer, not a standard post-quantum part)"),
]

# Grupos TLS fijados en el código (codigo/grupos.py): (id, nivel, clave del texto en grupos.T, qué detecta ES, EN)
_GRP = [
    ("PQC-TLS-GRP-001", "rojo", "FICHA_SIN_PQ", "Lista EXPLÍCITA de grupos TLS sin híbrido ML-KEM: Go `CurvePreferences`, Node `ecdhCurve` (no `'auto'`), Python `set_ecdh_curve` / `set_groups`, Java `jdk.tls.namedGroups` en código y `setNamedGroups`", "EXPLICIT TLS group list without a hybrid ML-KEM group: Go `CurvePreferences`, Node `ecdhCurve` (not `'auto'`), Python `set_ecdh_curve` / `set_groups`, Java `jdk.tls.namedGroups` in code and `setNamedGroups`"),
    ("PQC-TLS-GRP-002", "verde", "PQ", "Lista de grupos TLS en el código que SÍ incluye `X25519MLKEM768` (u otro híbrido ML-KEM)", "TLS group list in code that DOES include `X25519MLKEM768` (or another hybrid ML-KEM)"),
    ("PQC-TLS-GRP-003", "verde", "NODE_AUTO", "Node `ecdhCurve: 'auto'` (valor por defecto; trae el híbrido en las versiones con OpenSSL 3.5)", "Node `ecdhCurve: 'auto'` (default; has the hybrid on versions with OpenSSL 3.5)"),
]

# DNSSEC en archivos (codigo/dnssec.py): (id, nivel, clave del texto en dnssec.T, qué detecta ES, EN)
_DNSSEC = [
    ("PQC-DNSSEC-001", "rojo", "ALG_VIEJO", "Zona o llave DNSSEC con algoritmo obsoleto o SHA-1 (1, 3, 5, 6, 7, 12: RSAMD5, DSA, RSASHA1...)", "DNSSEC zone or key with an obsolete or SHA-1 algorithm (1, 3, 5, 6, 7, 12: RSAMD5, DSA, RSASHA1...)"),
    ("PQC-DNSSEC-002", "amarillo", "ALG_RSA", "DNSKEY/DS/RRSIG con RSA y SHA-2 (8 RSASHA256, 10 RSASHA512, NOT RECOMMENDED)", "DNSKEY/DS/RRSIG with RSA and SHA-2 (8 RSASHA256, 10 RSASHA512, NOT RECOMMENDED)"),
    ("PQC-DNSSEC-003", "amarillo", "ALG_ECDSA", "DNSKEY/DS/RRSIG con ECDSA (13, 14)", "DNSKEY/DS/RRSIG with ECDSA (13, 14)"),
    ("PQC-DNSSEC-004", "amarillo", "ALG_EDDSA", "DNSKEY/DS/RRSIG con EdDSA (15 Ed25519, 16 Ed448)", "DNSKEY/DS/RRSIG with EdDSA (15 Ed25519, 16 Ed448)"),
    ("PQC-DNSSEC-005", "verde", "ALG_PQ", "DNSKEY/DS/RRSIG con ML-DSA-44 (18, MLDSA44; experimental, sin estándar del IETF)", "DNSKEY/DS/RRSIG with ML-DSA-44 (18, MLDSA44; experimental, no IETF standard)"),
    ("PQC-DNSSEC-006", "amarillo", "ALG_DESCONOCIDO", "Número de algoritmo DNSSEC fuera de la lista confirmada (por confirmar)", "DNSSEC algorithm number outside the confirmed list (to be confirmed)"),
    ("PQC-DNSSEC-007", "amarillo", "DS_SHA1", "Registro DS/CDS con digest 1 (SHA-1)", "DS/CDS record with digest type 1 (SHA-1)"),
    ("PQC-DNSSEC-010", "verde", "TLSA", "Registro TLSA (DANE) con su uso, selector y tipo de coincidencia (solo informativo)", "TLSA (DANE) record with its usage, selector and matching type (informational only)"),
    ("PQC-DNSSEC-020", "rojo", "POL_VIEJO", "BIND `dnssec-policy` con algoritmo obsoleto, SHA-1 o RSA menor de 2048", "BIND `dnssec-policy` with an obsolete algorithm, SHA-1 or RSA under 2048"),
    ("PQC-DNSSEC-021", "amarillo", "POL_CLASICO", "BIND `dnssec-policy` con algoritmo clásico (RSA SHA-2, ECDSA, EdDSA)", "BIND `dnssec-policy` with a classical algorithm (RSA SHA-2, ECDSA, EdDSA)"),
    ("PQC-DNSSEC-022", "verde", "POL_PQ", "BIND `dnssec-policy` con MLDSA44", "BIND `dnssec-policy` with MLDSA44"),
    ("PQC-DNSSEC-023", "amarillo", "POL_DEFAULT", "BIND `dnssec-policy default` (ECDSAP256SHA256, clásico)", "BIND `dnssec-policy default` (ECDSAP256SHA256, classical)"),
    ("PQC-DNSSEC-030", "amarillo", "AUTO_DNSSEC", "BIND `auto-dnssec maintain|allow` (desaprobado; el algoritmo depende de llaves hechas a mano)", "BIND `auto-dnssec maintain|allow` (deprecated; the algorithm depends on hand-made keys)"),
]

# Windows / Schannel / IIS (codigo/windows.py): (id, nivel, clave del texto en windows.T, qué detecta ES, EN)
_WIN = [
    ("PQC-SCH-001", "rojo/amarillo", "PROTO_VIEJO", ".reg de Schannel: SSL 2.0 o 3.0 (rojo) o TLS 1.0 o 1.1 (amarillo) con `Enabled` distinto de 0 (llave por confirmar)", ".reg of Schannel: SSL 2.0 or 3.0 (red) or TLS 1.0 or 1.1 (yellow) with `Enabled` not 0 (key to be confirmed)"),
    ("PQC-SCH-002", "amarillo", "PROTO_NUEVO_OFF", ".reg de Schannel: TLS 1.2 o 1.3 apagado (`Enabled=0`); el híbrido ML-KEM es solo de TLS 1.3", ".reg of Schannel: TLS 1.2 or 1.3 turned off (`Enabled=0`); the ML-KEM hybrid is TLS 1.3 only"),
    ("PQC-SCH-003", "amarillo", "CIFRADO", ".reg de Schannel: cifrado RC4, RC2, DES, 3DES o NULL activado", ".reg of Schannel: RC4, RC2, DES, 3DES or NULL cipher enabled"),
    ("PQC-SCH-004", "rojo", "CURVAS_SIN_PQ", ".reg: política `EccCurves` sin grupo híbrido ML-KEM (llave por confirmar)", ".reg: `EccCurves` policy without a hybrid ML-KEM group (key to be confirmed)"),
    ("PQC-SCH-005", "verde", "CURVAS_PQ", ".reg: política `EccCurves` con grupo híbrido ML-KEM", ".reg: `EccCurves` policy with a hybrid ML-KEM group"),
    ("PQC-SCH-010", "verde", "CURVAS_PQ", "PowerShell: `Enable-TlsEccCurve` con un grupo ML-KEM (`X25519_MLKEM768`)", "PowerShell: `Enable-TlsEccCurve` with an ML-KEM group (`X25519_MLKEM768`)"),
    ("PQC-SCH-011", "amarillo", "PS_CURVA_CLASICA", "PowerShell: `Enable-TlsEccCurve` con una curva clásica y sin híbrido (informativo)", "PowerShell: `Enable-TlsEccCurve` with a classical curve and no hybrid (informational)"),
    ("PQC-SCH-012", "rojo", "PS_APAGA_PQ", "PowerShell: `Disable-TlsEccCurve` de un grupo ML-KEM", "PowerShell: `Disable-TlsEccCurve` of an ML-KEM group"),
    ("PQC-SCH-013", "amarillo", "PS_CIFRADO", "PowerShell: `Enable-TlsCipherSuite` de un cifrado débil (RC4, DES/3DES, NULL, MD5, EXPORT)", "PowerShell: `Enable-TlsCipherSuite` of a weak cipher (RC4, DES/3DES, NULL, MD5, EXPORT)"),
    ("PQC-SCH-020", "amarillo", "IIS_BINDING", "`applicationHost.config` con un sitio HTTPS: TLS lo decide Schannel (informativo, por confirmar)", "`applicationHost.config` with an HTTPS site: Schannel decides TLS (informational, to be confirmed)"),
]

# OpenPGP (codigo/openpgp.py): (id, nivel, clave del texto en openpgp.T, qué detecta ES, EN)
_PGP = [
    ("PQC-PGP-001", "rojo", "RSA_CORTA", "Llave pública OpenPGP RSA de menos de 2048 bits", "OpenPGP RSA public key under 2048 bits"),
    ("PQC-PGP-002", "rojo", "VIEJO", "Llave pública OpenPGP DSA o ElGamal", "OpenPGP DSA or ElGamal public key"),
    ("PQC-PGP-003", "rojo/amarillo", "RSA", "Llave pública OpenPGP RSA de 2048 bits o más (amarillo si es «solo firmar»; rojo si cifra o puede cifrar)", "OpenPGP RSA public key of 2048 bits or more (yellow if sign-only; red if it encrypts or may encrypt)"),
    ("PQC-PGP-004", "rojo/amarillo", "ECC", "Llave pública OpenPGP de curva elíptica (ECDSA, EdDSA, Ed25519, Ed448 amarillo; ECDH, X25519, X448 rojo)", "OpenPGP elliptic-curve public key (ECDSA, EdDSA, Ed25519, Ed448 yellow; ECDH, X25519, X448 red)"),
    ("PQC-PGP-005", "amarillo", "PQ_BORRADOR", "Llave OpenPGP con un algoritmo postcuántico cuyo número no está entre los confirmados del RFC 9980 (por confirmar)", "OpenPGP key with a post-quantum algorithm whose number is not among those confirmed in RFC 9980 (to be confirmed)"),
    ("PQC-PGP-006", "verde", "PQ", "Llave OpenPGP postcuántica con número de algoritmo confirmado (RFC 9980 e IANA: 30 a 36, ML-DSA, SLH-DSA y ML-KEM)", "OpenPGP post-quantum key with a confirmed algorithm number (RFC 9980 and IANA: 30 to 36, ML-DSA, SLH-DSA and ML-KEM)"),
    ("PQC-PGP-007", "amarillo", "DESCONOCIDO", "Llave OpenPGP con un número de algoritmo fuera de la lista confirmada (por confirmar)", "OpenPGP key with an algorithm number outside the confirmed list (to be confirmed)"),
    ("PQC-PGP-010", "rojo", "PRIVADA", "Llave PRIVADA de OpenPGP dentro del repositorio (armada o binaria): exposición, no se guarda nada de la llave", "OpenPGP PRIVATE key inside the repository (armored or binary): exposure, nothing of the key is stored"),
    ("PQC-PGP-011", "amarillo", "ILEGIBLE", "Archivo que dice ser una llave OpenPGP pero está dañado o cortado", "File that claims to be an OpenPGP key but is damaged or truncated"),
]

# PKI de la empresa (codigo/pki.py): (id, nivel, clave del texto en pki.T, qué detecta ES, EN)
_PKI = [
    ("PQC-PKI-001", "rojo/amarillo", "VAULT_RSA", "Vault PKI: `key_type` rsa en roles y CA (Terraform y `vault write`); amarillo (firma), rojo si es de menos de 2048 bits", "Vault PKI: rsa `key_type` in roles and CAs (Terraform and `vault write`); yellow (signing), red if under 2048 bits"),
    ("PQC-PKI-002", "amarillo", "VAULT_EC", "Vault PKI: `key_type` ec o ed25519", "Vault PKI: ec or ed25519 `key_type`"),
    ("PQC-PKI-003", "verde", "VAULT_PQ", "Vault PKI: `key_type` ml-dsa", "Vault PKI: ml-dsa `key_type`"),
    ("PQC-PKI-010", "rojo/amarillo", "CM_RSA", "cert-manager: CA propia (`isCA: true`) con llave RSA (sin `algorithm` es RSA 2048; amarillo, rojo si es de menos de 2048 bits)", "cert-manager: own CA (`isCA: true`) with an RSA key (no `algorithm` means RSA 2048; yellow, red if under 2048 bits)"),
    ("PQC-PKI-011", "amarillo", "CM_EC", "cert-manager: CA propia con llave ECDSA o Ed25519", "cert-manager: own CA with an ECDSA or Ed25519 key"),
    ("PQC-PKI-012", "verde", "CM_PQ", "cert-manager: CA propia con `algorithm: MLDSA`", "cert-manager: own CA with `algorithm: MLDSA`"),
    ("PQC-PKI-013", "amarillo", "CM_ISSUER", "cert-manager: `Issuer`/`ClusterIssuer` de tipo `ca` sin el `Certificate` de su CA en el archivo", "cert-manager: `ca` `Issuer`/`ClusterIssuer` without its CA `Certificate` in the file"),
    ("PQC-PKI-030", "rojo/amarillo", "STEP_RSA", "step-ca: provisioner JWK con llave RSA en `ca.json` (amarillo; rojo si es de menos de 2048 bits)", "step-ca: JWK provisioner with an RSA key in `ca.json` (yellow; red if under 2048 bits)"),
    ("PQC-PKI-031", "amarillo", "STEP_EC", "step-ca: provisioner JWK con llave EC u OKP en `ca.json`", "step-ca: JWK provisioner with an EC or OKP key in `ca.json`"),
]

# Certificados y CA en la nube (codigo/certcloud.py): (id, nivel, clave del texto en certcloud.T, qué detecta ES, EN)
_CAC = [
    ("PQC-CAC-001", "rojo/amarillo", "ACMPCA_RSA", "AWS Private CA: `key_algorithm` / `KeyAlgorithm` RSA_* de la CA (Terraform `aws_acmpca_certificate_authority` y CloudFormation `AWS::ACMPCA::CertificateAuthority`); menos de 2048 rojo, el resto amarillo", "AWS Private CA: RSA_* `key_algorithm` / `KeyAlgorithm` of the CA (Terraform `aws_acmpca_certificate_authority` and CloudFormation `AWS::ACMPCA::CertificateAuthority`); under 2048 red, the rest yellow"),
    ("PQC-CAC-002", "amarillo", "ACMPCA_EC", "AWS Private CA: `key_algorithm` EC_prime256v1, EC_secp384r1, EC_secp521r1 o SM2", "AWS Private CA: `key_algorithm` EC_prime256v1, EC_secp384r1, EC_secp521r1 or SM2"),
    ("PQC-CAC-003", "amarillo", "ACMPCA_FIRMA", "AWS Private CA: `signing_algorithm` / `SigningAlgorithm` clásico (SHA*WITHRSA, SHA*WITHECDSA, RSA-PSS, SM3WITHSM2)", "AWS Private CA: classical `signing_algorithm` / `SigningAlgorithm` (SHA*WITHRSA, SHA*WITHECDSA, RSA-PSS, SM3WITHSM2)"),
    ("PQC-CAC-004", "verde", "ACMPCA_PQ", "AWS Private CA: `key_algorithm` o `signing_algorithm` ML_DSA_44/65/87 en Terraform (proveedor AWS 6.21.0 o más nuevo)", "AWS Private CA: `key_algorithm` or `signing_algorithm` ML_DSA_44/65/87 in Terraform (AWS provider 6.21.0 or newer)"),
    ("PQC-CAC-010", "rojo/amarillo", "GCP_CA_RSA", "Google CA Service: `key_spec.algorithm` RSA_PSS_* o RSA_PKCS1_* en `google_privateca_certificate_authority`", "Google CA Service: RSA_PSS_* or RSA_PKCS1_* `key_spec.algorithm` in `google_privateca_certificate_authority`"),
    ("PQC-CAC-011", "amarillo", "GCP_CA_EC", "Google CA Service: `key_spec.algorithm` EC_P256_SHA256 o EC_P384_SHA384", "Google CA Service: `key_spec.algorithm` EC_P256_SHA256 or EC_P384_SHA384"),
    ("PQC-CAC-012", "amarillo", "GCP_CM", "Google Certificate Manager: `key_algorithm` RSA_2048 o ECDSA_P256 de `google_certificate_manager_certificate_issuance_config` (la llave de los certificados administrados)", "Google Certificate Manager: `key_algorithm` RSA_2048 or ECDSA_P256 of `google_certificate_manager_certificate_issuance_config` (the key of managed certificates)"),
    ("PQC-CAC-020", "rojo/amarillo", "AZ_CERT_RSA", "Azure Key Vault: `key_properties.key_type` RSA o RSA-HSM de `azurerm_key_vault_certificate` (con su `key_size`)", "Azure Key Vault: RSA or RSA-HSM `key_properties.key_type` of `azurerm_key_vault_certificate` (with its `key_size`)"),
    ("PQC-CAC-021", "amarillo", "AZ_CERT_EC", "Azure Key Vault: `key_properties.key_type` EC o EC-HSM (con su `curve`)", "Azure Key Vault: EC or EC-HSM `key_properties.key_type` (with its `curve`)"),
]

# Servicios (codigo/servicios.py): (id, nivel, clave del texto en servicios.T, qué detecta ES, EN)
_SVC = [
    ("PQC-SVC-001", "rojo", "SIN_TLS", "Postfix: smtpd/smtp_tls_security_level en none", "Postfix: smtpd/smtp_tls_security_level set to none"),
    ("PQC-SVC-002", "amarillo", "TLS_OPORTUNISTA", "Postfix: TLS solo oportunista (may)", "Postfix: opportunistic TLS only (may)"),
    ("PQC-SVC-003", "rojo", "PROTO_VIEJO", "Postfix: *_tls_protocols o *_mandatory_protocols que permiten SSL/TLS 1.0/1.1",
     "Postfix: *_tls_protocols or *_mandatory_protocols that allow SSL/TLS 1.0/1.1"),
    ("PQC-SVC-004", "amarillo", "PROTO_NO_QUITA", "Postfix: solo excluye SSL, no TLS 1.0/1.1", "Postfix: excludes SSL only, not TLS 1.0/1.1"),
    ("PQC-SVC-005", "rojo", "GRUPOS_SIN_PQ_POSTFIX", "Postfix: tls_eecdh_*_curves sin grupo ML-KEM", "Postfix: tls_eecdh_*_curves without an ML-KEM group"),
    ("PQC-SVC-006", "verde", "GRUPO_PQ_POSTFIX", "Postfix: curvas con grupo híbrido ML-KEM", "Postfix: curves with a hybrid ML-KEM group"),
    ("PQC-SVC-010", "rojo", "SIN_TLS", "Dovecot: ssl = no", "Dovecot: ssl = no"),
    ("PQC-SVC-011", "rojo", "PROTO_VIEJO", "Dovecot: ssl_min_protocol en SSLv3/TLS 1.0/1.1", "Dovecot: ssl_min_protocol at SSLv3/TLS 1.0/1.1"),
    ("PQC-SVC-020", "rojo", "SIN_TLS", "PostgreSQL: ssl = off", "PostgreSQL: ssl = off"),
    ("PQC-SVC-021", "rojo", "PROTO_VIEJO", "PostgreSQL: ssl_min_protocol_version en TLSv1/TLSv1.1", "PostgreSQL: ssl_min_protocol_version at TLSv1/TLSv1.1"),
    ("PQC-SVC-022", "rojo", "GRUPOS_SIN_PQ_PG", "PostgreSQL: ssl_groups sin grupo ML-KEM", "PostgreSQL: ssl_groups without an ML-KEM group"),
    ("PQC-SVC-023", "verde", "GRUPO_PQ", "PostgreSQL: ssl_groups con grupo híbrido ML-KEM", "PostgreSQL: ssl_groups with a hybrid ML-KEM group"),
    ("PQC-SVC-030", "rojo", "PROTO_VIEJO", "MySQL/MariaDB: tls_version con TLS 1.0/1.1", "MySQL/MariaDB: tls_version with TLS 1.0/1.1"),
    ("PQC-SVC-031", "amarillo", "SIN_VERIFICAR_TLS", "MySQL/MariaDB: require_secure_transport apagado", "MySQL/MariaDB: require_secure_transport off"),
    ("PQC-SVC-032", "amarillo", "MARIADB_SIN_RST", "MariaDB: require_secure_transport (no existe en MariaDB)", "MariaDB: require_secure_transport (does not exist in MariaDB)"),
    ("PQC-SVC-040", "amarillo", "REDIS_SIN_TLS", "Redis: puerto sin cifrar y sin tls-port (no solo local)", "Redis: unencrypted port with no tls-port (not local-only)"),
    ("PQC-SVC-041", "rojo", "PROTO_VIEJO", "Redis: tls-protocols con TLS 1.0/1.1", "Redis: tls-protocols with TLS 1.0/1.1"),
    ("PQC-SVC-042", "rojo", "GRUPOS_SIN_PQ_REDIS", "Redis: tls-groups sin grupo ML-KEM", "Redis: tls-groups without an ML-KEM group"),
    ("PQC-SVC-043", "verde", "GRUPO_PQ", "Redis: tls-groups con grupo híbrido ML-KEM", "Redis: tls-groups with a hybrid ML-KEM group"),
    ("PQC-SVC-050", "rojo", "JAVA_PROTO", "java.security: jdk.tls.disabledAlgorithms no deshabilita TLSv1/TLSv1.1",
     "java.security: jdk.tls.disabledAlgorithms does not disable TLSv1/TLSv1.1"),
    ("PQC-SVC-051", "amarillo", "JAVA_SHA1", "java.security: jdk.tls.disabledAlgorithms sin entrada de SHA-1",
     "java.security: jdk.tls.disabledAlgorithms without a SHA-1 entry"),
    ("PQC-SVC-052", "rojo/amarillo", "JAVA_RSA_SIN", "java.security: RSA sin límite de tamaño o menor de 2048 bits",
     "java.security: RSA with no size limit or under 2048 bits"),
    ("PQC-SVC-062", "amarillo", "JAVA_GRUPOS_SECURITY", "Java: jdk.tls.namedGroups en java.security (es propiedad de sistema, sin efecto)", "Java: jdk.tls.namedGroups in java.security (it is a system property, no effect)"),
    ("PQC-SVC-060", "rojo", "GRUPOS_SIN_PQ", "Java: jdk.tls.namedGroups sin grupo ML-KEM", "Java: jdk.tls.namedGroups without an ML-KEM group"),
    ("PQC-SVC-061", "verde", "GRUPO_PQ", "Java: jdk.tls.namedGroups con grupo híbrido ML-KEM", "Java: jdk.tls.namedGroups with a hybrid ML-KEM group"),
]

# Móvil y contenedores (codigo/movil.py): (id, nivel, clave del texto en movil.T, qué detecta ES, EN)
_MOV = [
    ("PQC-MOV-001", "rojo", "AND_CLEAR", "Android: network_security_config con tráfico sin cifrar permitido",
     "Android: network_security_config allowing cleartext traffic"),
    ("PQC-MOV-002", "rojo", "AND_MANIFEST", "Android: AndroidManifest con usesCleartextTraffic en verdadero",
     "Android: AndroidManifest with usesCleartextTraffic set to true"),
    ("PQC-MOV-003", "amarillo", "AND_USER", "Android: la app confía en certificados instalados por el usuario",
     "Android: the app trusts user-installed certificates"),
    ("PQC-MOV-004", "rojo", "AND_PIN", "Android: pin-set con huella SHA-1", "Android: pin-set with a SHA-1 fingerprint"),
    ("PQC-MOV-010", "rojo", "IOS_ARBITRARIO", "iOS: NSAllowsArbitraryLoads en verdadero (ATS apagado)",
     "iOS: NSAllowsArbitraryLoads set to true (ATS off)"),
    ("PQC-MOV-011", "amarillo", "IOS_EXCEPCION", "iOS: excepciones de ATS (HTTP sin cifrar en web, medios o un dominio)",
     "iOS: ATS exceptions (cleartext HTTP for web content, media or one domain)"),
    ("PQC-MOV-012", "rojo", "IOS_TLS_MIN", "iOS: NSExceptionMinimumTLSVersion en TLS 1.0 o 1.1",
     "iOS: NSExceptionMinimumTLSVersion set to TLS 1.0 or 1.1"),
    ("PQC-MOV-013", "amarillo", "IOS_FS", "iOS: excepción que quita el secreto perfecto",
     "iOS: exception that removes forward secrecy"),
    ("PQC-MOV-020", "rojo", "OSSL_VIEJO", "Dockerfile: OpenSSL configurado para aceptar TLS 1.0/1.1/SSLv3 o SECLEVEL=0",
     "Dockerfile: OpenSSL configured to accept TLS 1.0/1.1/SSLv3 or SECLEVEL=0"),
    ("PQC-MOV-021", "rojo", "NODE_TLS_VIEJO", "Contenedor: Node con --tls-min-v1.0 o --tls-min-v1.1",
     "Container: Node with --tls-min-v1.0 or --tls-min-v1.1"),
    ("PQC-MOV-022", "rojo", "SIN_VERIFICAR", "Contenedor/Helm: verificación de certificados apagada",
     "Container/Helm: certificate verification turned off"),
    ("PQC-MOV-030", "rojo", "HELM_TLS_MIN", "Helm values: versión mínima de TLS 1.0/1.1/SSLv3",
     "Helm values: minimum TLS version of 1.0/1.1/SSLv3"),
    ("PQC-MOV-031", "amarillo", "TLS_APAGADO", "Helm values: TLS desactivado", "Helm values: TLS disabled"),
]

# Almacenes de llaves y certificados (codigo/almacenes.py): se arman con textos propios.
_ALM = [
    ("PQC-ALM-KEY-001", "rojo", "Llave privada guardada dentro del repositorio", "A private key stored inside the repository",
     "Quien tenga el repositorio podría usarla; no se muestra su contenido.",
     "Anyone with the repository could use it; its content is not shown.",
     "Sácala del repositorio, considérala comprometida, genera una nueva y guárdala en un gestor de secretos.",
     "Remove it from the repository, treat it as compromised, create a new one and keep it in a secrets manager."),
    ("PQC-ALM-VENC-001", "rojo", "Certificado dentro de un almacén o archivo que ya venció",
     "A certificate inside a store or file that has already expired",
     "Un certificado vencido deja de ser confiable.", "An expired certificate is no longer trusted.",
     "Renuévalo o quítalo si ya no se usa.", "Renew it, or remove it if unused."),
    ("PQC-ALM-VENC-002", "amarillo", "Certificado dentro de un almacén o archivo que vence en menos de 30 días",
     "A certificate inside a store or file that expires in under 30 days",
     "Si vence, deja de ser confiable.", "If it expires, it stops being trusted.",
     "Renuévalo antes de la fecha.", "Renew it before the deadline."),
    ("PQC-ALM-INFO-001", "amarillo", "Almacén con más de 100 certificados", "Store with more than 100 certificates",
     "Solo se detallan los primeros 100; el resto no se revisó.", "Only the first 100 are detailed; the rest were not checked.",
     "Revisa el resto con `pqc-scan red --archivo-cert`.", "Check the rest with `pqc-scan red --archivo-cert`."),
    ("PQC-ALM-P12-001", "rojo", "Almacén PKCS#12 con una llave privada dentro del repositorio",
     "PKCS#12 store holding a private key inside the repository",
     "La llave podría usarse por quien tenga el repositorio (no se muestra ni se guarda).",
     "The key could be used by anyone with the repository (it is not shown or stored).",
     "Sácalo del repositorio, considera la llave comprometida y guárdala en un gestor de secretos.",
     "Remove it from the repository, treat the key as compromised and keep it in a secrets manager."),
    ("PQC-ALM-P12-002", "amarillo", "Almacén PKCS#12 protegido con contraseña", "Password-protected PKCS#12 store",
     "No se pudo revisar su contenido.", "Its content could not be checked.",
     "Pon la contraseña en una variable de entorno y usa `--contrasena-p12-env NOMBRE`.",
     "Put the password in an environment variable and use `--contrasena-p12-env NAME`."),
    ("PQC-ALM-P12-003", "amarillo", "Almacén PKCS#12 sin certificados", "PKCS#12 store without certificates",
     "No se encontró nada que evaluar.", "There was nothing to evaluate.",
     "Revísalo a mano con `openssl pkcs12 -info`.", "Check it manually with `openssl pkcs12 -info`."),
    ("PQC-ALM-JKS-001", "amarillo", "Almacén Java JKS o JCEKS", "Java JKS or JCEKS keystore",
     "Puede traer llaves y certificados viejos; sus llaves privadas no se leen.",
     "It may hold old keys and certificates; its private keys are never read.",
     "Revísalo con `keytool -list -v -keystore ARCHIVO`; si trae llaves privadas, no debería estar en el repositorio.",
     "Run `keytool -list -v -keystore FILE`; a store with private keys should not be in the repository."),
]


def _nivel_codigo(r) -> str:
    """Nivel que puede dar una regla de código. RSA/ECC con uso visible siguen el criterio único (O-074):
    pueden salir amarillo si el texto encontrado firma."""
    if (r.nivel == "rojo" and r.familia in ("RSA", "ECC") and r.id not in _R.USO_NO_VISIBLE
            and (r.nombrar is not None or r.primitiva == "signature")):
        return "rojo/amarillo"
    if r.id in _uso.REGLAS_TLS12_CODIGO:   # O-077: rojo si fija TLS 1.2 (o es el máximo); amarillo si es el mínimo o va con TLS 1.3
        return "rojo/amarillo"
    return r.nivel


def _de_regla(r, grupo: str) -> dict:
    es, en = _FAM_QUE.get(r.familia, (r.familia, r.familia))
    sufijo = f" ({', '.join(r.lenguajes)})" if r.lenguajes else ""
    return {"id": r.id, "nivel": _nivel_codigo(r), "grupo": grupo,
            "detecta_es": f"{es}: {r.algoritmo}{sufijo}", "detecta_en": f"{en}: {r.algoritmo}{sufijo}",
            "por_que_es": r.explicacion_es, "por_que_en": r.explicacion_en,
            "arreglo_es": r.arreglo_es, "arreglo_en": r.arreglo_en}


def catalogo() -> list[dict]:
    """Todas las reglas reales del escáner, ordenadas por grupo e id."""
    out: list[dict] = []
    for r in _R.TODAS:
        out.append(_de_regla(r, "codigo"))
    pos = {r.id for r in _R.TODAS}
    for r in _leng.TODAS_LENG:
        if r.id not in pos:
            out.append(_de_regla(r, "lenguajes"))
    for r in _sim.REGLAS + _sim.REGLAS_MD:   # R16.1: cifrado simétrico débil (todos los lenguajes) + MD2/MD4 (R40)
        out.append(_de_regla(r, "simetrico"))
    # Regla especial del motor: RSA con llave corta (se activa al ver el tamaño).
    t = _R.textos_rsa_corta(1024)
    out.append({"id": _R.RSA_CORTA_ID, "nivel": "rojo", "grupo": "codigo", "detecta_es": "RSA con llave corta (menos de 2048 bits)",
                "detecta_en": "RSA with a short key (under 2048 bits)",
                "por_que_es": t["explicacion_es"], "por_que_en": t["explicacion_en"],
                "arreglo_es": t["arreglo_es"], "arreglo_en": t["arreglo_en"]})
    for nivel, regla, alg_es, alg_en, T in (
            ("amarillo", "PQC-DEP-001", "Librería de criptografía clásica", "Classical cryptography library", _dep.T_CLASICA),
            ("amarillo", "PQC-DEP-002", "BouncyCastle anterior a 1.79", "BouncyCastle older than 1.79", _dep.T_BC),
            ("amarillo", "PQC-DEP-003", "OpenSSL anterior a 3.5 fijado en un Dockerfile (por confirmar) o pedido en CMake, Conan, vcpkg o Meson",
             "OpenSSL older than 3.5 pinned in a Dockerfile (to be confirmed) or required in CMake, Conan, vcpkg or Meson", _dep.T_OPENSSL),
            ("amarillo", "PQC-DEP-004", "Librería Kyber de borrador (obsoleta)", "Draft Kyber library (obsolete)", _dep.T_KYBER),
            ("amarillo", "PQC-DEP-021", "BouncyCastle.Cryptography (C#) anterior a 2.5.0", "BouncyCastle.Cryptography (C#) older than 2.5.0", _dep.T_BC_NET),
            ("amarillo", "PQC-DEP-022", "rustls anterior a 0.23.22 (sin X25519MLKEM768)", "rustls older than 0.23.22 (no X25519MLKEM768)", _dep.T_RUSTLS),
            ("amarillo", "PQC-DEP-023", "rustls 0.23 con `default-features = false` y sin la función `aws_lc_rs` (Cargo.toml) o sin aws-lc-rs (Cargo.lock)",
             "rustls 0.23 with `default-features = false` and without the `aws_lc_rs` feature (Cargo.toml) or without aws-lc-rs (Cargo.lock)", _dep.T_RUSTLS_SIN_AWS),
            ("verde", "PQC-DEP-010", "Librería postcuántica", "Post-quantum library", _dep.T_PQ)):
        fmt = {"nombre": "<paquete>", "que": "<algoritmo>", "version": "<versión>", "minima": "3.5"}
        out.append({"id": regla, "nivel": nivel, "grupo": "dependencias", "detecta_es": alg_es, "detecta_en": alg_en,
                    "por_que_es": T[0].format(**fmt), "arreglo_es": T[1].format(**fmt),
                    "por_que_en": T[2].format(**fmt), "arreglo_en": T[3].format(**fmt)})
    for id_, des, den, T in (
            ("PQC-DEP-020", "C/C++ (CMake, Conan, vcpkg, Meson): LibreSSL anterior a 4.2, wolfSSL anterior a 5.8 o Mbed TLS (de Mbed TLS: no encontramos soporte postcuántico anunciado; por confirmar)",
             "C/C++ (CMake, Conan, vcpkg, Meson): LibreSSL older than 4.2, wolfSSL older than 5.8 or Mbed TLS (for Mbed TLS: no announced post-quantum support found; to be confirmed)", _dpc.T_LIB_VIEJA),):
        out.append({"id": id_, "nivel": "amarillo", "grupo": "dependencias", "detecta_es": des, "detecta_en": den,
                    "por_que_es": T[0].format_map(_Marca()), "arreglo_es": T[1].format_map(_Marca()),
                    "por_que_en": T[2].format_map(_Marca()), "arreglo_en": T[3].format_map(_Marca())})
    t = _rkx.T["KX"]
    out.append({"id": "PQC-RS-010", "nivel": "rojo", "grupo": "lenguajes",
                "detecta_es": "Rust: `kx_groups` de rustls con solo grupos clásicos (sin X25519MLKEM768 ni ML-KEM)",
                "detecta_en": "Rust: rustls `kx_groups` with classical groups only (no X25519MLKEM768 or ML-KEM)",
                "por_que_es": t[0].format(v="<grupos>"), "arreglo_es": t[1],
                "por_que_en": t[2].format(v="<groups>"), "arreglo_en": t[3]})
    for id_, nivel, clave, des, den in (
            ("PQC-DEP-030", "amarillo", "FICHA_GO", "Go: la directiva `go` de `go.mod` es menor que 1.24 (`tlsmlkem=0` por defecto): sube el lenguaje", "Go: the `go` directive in `go.mod` is below 1.24 (`tlsmlkem=0` by default): upgrade the language"),
            ("PQC-DEP-031", "rojo", "GO_DEBUG", "Go: `godebug tlsmlkem=0` en `go.mod` o `//go:debug tlsmlkem=0` en el código (apaga el híbrido a propósito)", "Go: `godebug tlsmlkem=0` in `go.mod` or `//go:debug tlsmlkem=0` in code (turns the hybrid off on purpose)"),
            ("PQC-DEP-032", "amarillo", "NODE", "Node: `engines.node`, `.nvmrc` o `.node-version` permiten versiones sin OpenSSL 3.5 (llega en 22.20.0, 24.5.0 y 25.0.0)", "Node: `engines.node`, `.nvmrc` or `.node-version` allow versions without OpenSSL 3.5 (arrives in 22.20.0, 24.5.0 and 25.0.0)"),
            ("PQC-DEP-033", "verde", "PY", "Python (informativo): `requires-python` o `.python-version` menores que 3.15 (`set_groups` llega en 3.15)", "Python (informational): `requires-python` or `.python-version` below 3.15 (`set_groups` arrives in 3.15)"),
            ("PQC-DEP-034", "amarillo", "JAVA", "Java: `maven.compiler.release`, `<release>`, `toolchain languageVersion` o `.java-version` menores que 27 (JEP 527)", "Java: `maven.compiler.release`, `<release>`, `toolchain languageVersion` or `.java-version` below 27 (JEP 527)"),
            ("PQC-DEP-035", "verde", "FICHA_VERDE", "La versión declarada del lenguaje (Go, Node, Python, Java) ya trae el TLS híbrido", "The declared language version (Go, Node, Python, Java) already ships hybrid TLS")):
        t = _dpr.T[clave]
        out.append({"id": id_, "nivel": nivel, "grupo": "dependencias", "detecta_es": des, "detecta_en": den,
                    "por_que_es": t[0].format_map(_Marca()), "arreglo_es": t[1].format_map(_Marca()),
                    "por_que_en": t[2].format_map(_Marca()), "arreglo_en": t[3].format_map(_Marca())})
    for id_, nivel, clave, des, den in _IAC:
        t = _iac.T[clave]
        out.append({"id": id_, "nivel": nivel, "grupo": "iac", "detecta_es": des, "detecta_en": den,
                    "por_que_es": t[0].format_map(_Marca()), "arreglo_es": t[1].format_map(_Marca()),
                    "por_que_en": t[2].format_map(_Marca()), "arreglo_en": t[3].format_map(_Marca())})
    for id_, nivel, clave, des, den in _MOV:
        t = _movil.T[clave]
        out.append({"id": id_, "nivel": nivel, "grupo": "movil", "detecta_es": des, "detecta_en": den,
                    "por_que_es": t[0].format_map(_Marca()), "arreglo_es": t[1].format_map(_Marca()),
                    "por_que_en": t[2].format_map(_Marca()), "arreglo_en": t[3].format_map(_Marca())})
    for id_, nivel, clave, des, den in _MALLA:
        t = _malla.T[clave]
        out.append({"id": id_, "nivel": nivel, "grupo": "malla", "detecta_es": des, "detecta_en": den,
                    "por_que_es": t[0].format_map(_Marca()), "arreglo_es": t[1].format_map(_Marca()),
                    "por_que_en": t[2].format_map(_Marca()), "arreglo_en": t[3].format_map(_Marca())})
    for id_, nivel, clave, des, den in _SCR:
        t = _scr.T[clave]
        out.append({"id": id_, "nivel": nivel, "grupo": "scripts", "detecta_es": des, "detecta_en": den,
                    "por_que_es": t[0].format_map(_Marca()), "arreglo_es": t[1].format_map(_Marca()),
                    "por_que_en": t[2].format_map(_Marca()), "arreglo_en": t[3].format_map(_Marca())})
    for id_, nivel, clave, des, den in _JWTC:
        t = _jwtc.T[clave]
        out.append({"id": id_, "nivel": nivel, "grupo": "jwt", "detecta_es": des, "detecta_en": den,
                    "por_que_es": t[0].format_map(_Marca()), "arreglo_es": t[1].format_map(_Marca()),
                    "por_que_en": t[2].format_map(_Marca()), "arreglo_en": t[3].format_map(_Marca())})
    for grupo, mod, tabla in (("agilidad", _agil, _agil.CATALOGO), ("maluso", _maluso, _maluso.CATALOGO),
                             ("importar", _imp, _imp.CATALOGO)):
        for id_, nivel, clave, des, den in tabla:
            t = mod.T[clave]
            out.append({"id": id_, "nivel": nivel, "grupo": grupo, "detecta_es": des, "detecta_en": den,
                        "por_que_es": t[0].format_map(_Marca()), "arreglo_es": t[1].format_map(_Marca()),
                        "por_que_en": t[2].format_map(_Marca()), "arreglo_en": t[3].format_map(_Marca())})
    for id_, nivel, clave, des, den in _KMS:
        t = _kms.T[clave]
        out.append({"id": id_, "nivel": nivel, "grupo": "kms", "detecta_es": des, "detecta_en": den,
                    "por_que_es": t[0].format_map(_Marca()), "arreglo_es": t[1].format_map(_Marca()),
                    "por_que_en": t[2].format_map(_Marca()), "arreglo_en": t[3].format_map(_Marca())})
    for id_, nivel, clave, des, den in _AZ:
        t = _az.T[clave]
        out.append({"id": id_, "nivel": nivel, "grupo": "azure", "detecta_es": des, "detecta_en": den,
                    "por_que_es": t[0].format_map(_Marca()), "arreglo_es": t[1].format_map(_Marca()),
                    "por_que_en": t[2].format_map(_Marca()), "arreglo_en": t[3].format_map(_Marca())})
    for id_, nivel, clave, des, den in _VPN:
        t = _vpn.T[clave]
        out.append({"id": id_, "nivel": nivel, "grupo": "vpn", "detecta_es": des, "detecta_en": den,
                    "por_que_es": t[0].format_map(_Marca()), "arreglo_es": t[1].format_map(_Marca()),
                    "por_que_en": t[2].format_map(_Marca()), "arreglo_en": t[3].format_map(_Marca())})
    for id_, nivel, clave, des, den in _DNSSEC:
        t = _dnssec.T[clave]
        out.append({"id": id_, "nivel": nivel, "grupo": "dnssec", "detecta_es": des, "detecta_en": den,
                    "por_que_es": t[0].format_map(_Marca()), "arreglo_es": t[1].format_map(_Marca()),
                    "por_que_en": t[2].format_map(_Marca()), "arreglo_en": t[3].format_map(_Marca())})
    for id_, nivel, clave, des, den in _PGP:
        t = _pgp.T[clave]
        out.append({"id": id_, "nivel": nivel, "grupo": "openpgp", "detecta_es": des, "detecta_en": den,
                    "por_que_es": t[0].format_map(_Marca()), "arreglo_es": t[1].format_map(_Marca()),
                    "por_que_en": t[2].format_map(_Marca()), "arreglo_en": t[3].format_map(_Marca())})
    for id_, nivel, clave, des, den in _PKI:
        t = _pki.T[clave]
        out.append({"id": id_, "nivel": nivel, "grupo": "pki", "detecta_es": des, "detecta_en": den,
                    "por_que_es": t[0].format_map(_Marca()), "arreglo_es": t[1].format_map(_Marca()),
                    "por_que_en": t[2].format_map(_Marca()), "arreglo_en": t[3].format_map(_Marca())})
    for id_, nivel, clave, des, den in _CAC:
        t = _cac.T[clave]
        out.append({"id": id_, "nivel": nivel, "grupo": "cac", "detecta_es": des, "detecta_en": den,
                    "por_que_es": t[0].format_map(_Marca()), "arreglo_es": t[1].format_map(_Marca()),
                    "por_que_en": t[2].format_map(_Marca()), "arreglo_en": t[3].format_map(_Marca())})
    for id_, nivel, clave, des, den in _GRP:
        t = _grupos.T[clave]
        out.append({"id": id_, "nivel": nivel, "grupo": "tlsgrupos", "detecta_es": des, "detecta_en": den,
                    "por_que_es": t[0].format_map(_Marca()), "arreglo_es": t[1].format_map(_Marca()),
                    "por_que_en": t[2].format_map(_Marca()), "arreglo_en": t[3].format_map(_Marca())})
    for id_, nivel, clave, des, den in _WIN:
        t = _win.T[clave]
        out.append({"id": id_, "nivel": nivel, "grupo": "windows", "detecta_es": des, "detecta_en": den,
                    "por_que_es": t[0].format_map(_Marca()), "arreglo_es": t[1].format_map(_Marca()),
                    "por_que_en": t[2].format_map(_Marca()), "arreglo_en": t[3].format_map(_Marca())})
    for id_, nivel, clave, des, den in _SVC:
        t = _svc.T[clave]
        out.append({"id": id_, "nivel": nivel, "grupo": "servicios", "detecta_es": des, "detecta_en": den,
                    "por_que_es": t[0].format_map(_Marca()), "arreglo_es": t[1].format_map(_Marca()),
                    "por_que_en": t[2].format_map(_Marca()), "arreglo_en": t[3].format_map(_Marca())})
    for id_, nivel, des, den, pes, pen, aes, aen in _ALM:
        out.append({"id": id_, "nivel": nivel, "grupo": "almacenes", "detecta_es": des, "detecta_en": den,
                    "por_que_es": pes, "por_que_en": pen, "arreglo_es": aes, "arreglo_en": aen})
    for (id_, nivel, grupo, des, den, pes, pen, aes, aen) in _OTRAS:
        out.append({"id": id_, "nivel": nivel, "grupo": grupo, "detecta_es": des, "detecta_en": den,
                    "por_que_es": pes, "por_que_en": pen, "arreglo_es": aes, "arreglo_en": aen})
    for r in out:   # R20.7: explicación sencilla para el dueño (el texto técnico no se toca)
        f = _fd.ficha(r["id"], r["nivel"])
        r["dueno_es"], r["dueno_en"], r["quien"] = f["es"], f["en"], f["quien"]
    orden = {g: i for i, (g, _, _) in enumerate(_GRUPOS)}
    return sorted(out, key=lambda x: (orden[x["grupo"]], x["id"]))


# --- Markdown ---------------------------------------------------------------------------------
_INTRO_ES = """## Qué significa el semáforo

- **Rojo:** hoy es vulnerable a una computadora cuántica, o ya está roto. Hay que cambiarlo; planea el cambio con tiempo.
- **Amarillo:** no está roto, pero conviene planear el cambio, o no se pudo comprobar. Es la lista de «pendientes con calma».
- **Verde:** ya usa criptografía postcuántica o híbrida, o no hay nada que hacer. Solo hay que mantenerlo.

El semáforo general de un reporte es el peor de sus hallazgos. Cada fila de abajo es una regla real del escáner. La columna «En palabras sencillas» es para el dueño: dice qué pasa si no se arregla y quién lo arregla, y sus siglas llevan liga al glosario. Las demás columnas son el detalle técnico.
"""
_INTRO_EN = """## What the traffic light means

- **Red:** it is vulnerable to a quantum computer today, or already broken. It needs to change; plan it ahead.
- **Yellow:** not broken, but worth planning, or it could not be checked. This is the "calm to-do" list.
- **Green:** it already uses post-quantum or hybrid cryptography, or there is nothing to do. Just keep it that way.

The overall traffic light of a report is the worst of its findings. Each row below is a real scanner rule. The "In plain words" column is for the owner: it says what happens if it is not fixed and who fixes it, and its acronyms link to the glossary. The other columns are the technical detail.
"""
from . import textos as _tx
from . import letra as _letra
from .. import semaforo_uso as _uso

AVISO_ES = _tx.AVISO["resumen"]["es"]
AVISO_EN = _tx.AVISO["resumen"]["en"]
_ETIQ = {"rojo": "ROJO", "amarillo": "AMARILLO", "verde": "VERDE",
         "rojo/amarillo": "ROJO / AMARILLO", "rojo/amarillo/verde": "ROJO / AMARILLO / VERDE",
         "verde/amarillo": "VERDE / AMARILLO"}
_ETIQ_EN = {"rojo": "RED", "amarillo": "YELLOW", "verde": "GREEN",
            "rojo/amarillo": "RED / YELLOW", "rojo/amarillo/verde": "RED / YELLOW / GREEN",
            "verde/amarillo": "GREEN / YELLOW"}


def _c(t: str) -> str:
    return " ".join(str(t).replace("|", "/").split())


# Siglas que pueden salir en las explicaciones sencillas -> término del glosario (mismo id en ES y EN).
SIGLAS_GLOSARIO = {"RSA": "t3", "Diffie-Hellman": "t5", "TLS": "t14", "SSH": "t15", "VPN": "t16", "KMS": "t19",
                   "TI": "t40", "IT": "t40", "DNSSEC": "t41", "HTTPS": "t42", "SHA-1": "t43", "MD5": "t43",
                   "ML-KEM": "t9", "ML-DSA": "t10", "SLH-DSA": "t11", "NIST": "t7", "CA": "t18", "PKI": "t18",
                   "SBOM": "t23", "CBOM": "t24", "SARIF": "t25", "CFDI": "t31", "PAC": "t32", "SAT": "t33", "MCP": "t35", "CI": "t36"}
GLOSARIO_ES = "../pagina/glosario.html"
GLOSARIO_EN = "../pagina/en/glossary.html"


def con_ligas(texto: str, en: bool) -> str:
    """Pone en el texto una liga al glosario en cada sigla (las demás palabras quedan igual)."""
    base = GLOSARIO_EN if en else GLOSARIO_ES
    return _fd.SIGLA.sub(lambda m: f"[{m.group(0)}]({base}#{SIGLAS_GLOSARIO[m.group(0)]})"
                         if m.group(0) in SIGLAS_GLOSARIO else m.group(0), texto)


def _tabla(reglas: list[dict], en: bool) -> list[str]:
    s = "en" if en else "es"
    et = _ETIQ_EN if en else _ETIQ
    cab = ("| Id | Level | In plain words | What it detects | Why | Fix |" if en
           else "| Id | Nivel | En palabras sencillas | Qué detecta | Por qué | Arreglo |")
    L = [cab, "|---|---|---|---|---|---|"]
    for r in reglas:
        L.append(f"| `{r['id']}` | {et[r['nivel']]} | {_c(con_ligas(r['dueno_' + s], en))} | {_c(r['detecta_' + s])} | "
                 f"{_c(r['por_que_' + s])} | {_c(r['arreglo_' + s])} |")
    return L


def _tabla_cobertura(en: bool) -> list[str]:
    """Tabla de cobertura por librería (R39, O-071). La calcula `codigo/cobertura.py` corriendo el propio escáner."""
    from ..codigo import cobertura
    def cel(v):
        return "—" if v[1] == 0 else f"{v[0]}/{v[1]}"
    if en:
        intro = ("Coverage by library, computed by the scanner itself over our own one-line fragments (public API names; see "
                 "`tepantli/codigo/cobertura.py`). It checks that a finding shows up on that line with placeholder arguments; it "
                 "does not measure false positives in real code. «Neutral» are calls that must NOT raise any finding: it must "
                 "always be all of them.")
        cab = "| Library | Quantum-vulnerable | Weak today | Post-quantum (green) | Neutral without finding |"
        tit = "### Coverage by library"
    else:
        intro = ("Cobertura por librería, calculada por el propio escáner sobre fragmentos de una línea escritos por nosotros "
                 "(nombres públicos de cada API; ver `tepantli/codigo/cobertura.py`). Revisa que salga un hallazgo en esa línea "
                 "con argumentos de relleno; no mide falsos positivos en código real. «Neutrales» son llamadas que NO deben "
                 "avisar nada: siempre deben salir todas.")
        cab = "| Librería | Vulnerable a cuántica | Débil hoy | Postcuántico (verde) | Neutrales sin aviso |"
        tit = "### Cobertura por librería"
    L = [tit, "", intro, "", cab, "|---|---|---|---|---|"]
    for r in cobertura.calcular():
        L.append(f"| {r['libreria']} | {cel(r['qv'])} | {cel(r['debil'])} | {cel(r['pq'])} | {cel(r['neutro'])} |")
    return L


def filas_tls_version() -> list[dict]:
    """Reglas de versión de TLS fija en el CÓDIGO (O-078), sacadas de las propias reglas: una fila por regla de TLS 1.2 con el
    id de su regla «crítica» hermana (TLS 1.0/1.1 y SSL del mismo lenguaje). Todas usan `semaforo_uso.nivel_tls12`."""
    todas = list(_R.TODAS) + [r for r in _leng.TODAS_LENG if r.id not in {x.id for x in _R.TODAS}]
    viejas = [r for r in todas if r.familia == "TLS" and r.algoritmo == "TLS 1.0" and r.nivel == "rojo"]
    filas = []
    for r in sorted((r for r in todas if r.id in _uso.REGLAS_TLS12_CODIGO), key=lambda r: (bool(r.lenguajes), r.id)):
        hermanas = [v.id for v in viejas if tuple(v.lenguajes or ()) == tuple(r.lenguajes or ())]
        filas.append({"id": r.id, "lenguajes": list(r.lenguajes or ()), "criticas": hermanas})
    return filas


def _tabla_tls_version(en: bool) -> list[str]:
    """Tabla «Reglas de versión TLS» de REGLAS.md (O-078): misma entrada conceptual, mismo nivel y gravedad en cada lenguaje."""
    if en:
        tit = "### TLS version rules"
        intro = ("One criterion for every rule that pins a TLS version in code (`semaforo_uso.nivel_tls12`; the test "
                 "`tests/test_tls_version_r41.py` checks the same concept gives the same level and severity in each language). "
                 "TLS 1.2 is not broken, but X25519MLKEM768 only exists in TLS 1.3: a line that pins or caps the version at 1.2 "
                 "closes the door to the hybrid exchange.")
        cab = "| Rule | Language | Red, severity «high» | Yellow | Red, severity «critical» |"
        todos = "all (Java, Go, Python, Node, Rust, PHP, Ruby, ...)"
        alto = ("pins or caps TLS 1.2 (`MaxVersion`, `maximum_version`, `getInstance(\"TLSv1.2\")`, `PROTOCOL_TLSv1_2`, "
                "`secureProtocol`, `max_version`, `Tls12` alone, PHP `STREAM_CRYPTO_METHOD_TLSv1_2_CLIENT/SERVER` (exact), cURL `CURL_SSLVERSION_MAX_TLSv1_2`...)")
        amar = "TLS 1.2 as the minimum (`MinVersion`, `minimum_version`, `min_version`, cURL `CURL_SSLVERSION_TLSv1_2` = «1.2 or later»...) or next to TLS 1.3"
        crit_p = "TLS 1.0/1.1 or SSL, in any role: "
        cfg = ("Configuration files use the same criterion: " + ", ".join(sorted(_uso.REGLAS_TLS12_MAX - _uso.REGLAS_TLS12_CODIGO))
               + " (a maximum of TLS 1.2 is red «high»; a minimum is yellow); TLS 1.0/1.1 is red «critical».")
    else:
        tit = "### Reglas de versión TLS"
        intro = ("Un solo criterio para toda regla que fija una versión de TLS en el código (`semaforo_uso.nivel_tls12`; la prueba "
                 "`tests/test_tls_version_r41.py` vigila que el mismo concepto dé el mismo nivel y gravedad en cada lenguaje). "
                 "TLS 1.2 no está roto, pero X25519MLKEM768 solo existe en TLS 1.3: una línea que fija o topa la versión en 1.2 "
                 "le cierra la puerta al intercambio híbrido.")
        cab = "| Regla | Lenguaje | Rojo, gravedad «alto» | Amarillo | Rojo, gravedad «crítico» |"
        todos = "todos (Java, Go, Python, Node, Rust, PHP, Ruby, ...)"
        alto = ("fija o topa TLS 1.2 (`MaxVersion`, `maximum_version`, `getInstance(\"TLSv1.2\")`, `PROTOCOL_TLSv1_2`, "
                "`secureProtocol`, `max_version`, `Tls12` solo, PHP `STREAM_CRYPTO_METHOD_TLSv1_2_CLIENT/SERVER` (exacto), cURL `CURL_SSLVERSION_MAX_TLSv1_2`...)")
        amar = "TLS 1.2 como mínimo (`MinVersion`, `minimum_version`, `min_version`, cURL `CURL_SSLVERSION_TLSv1_2` = «1.2 o más»...) o junto a TLS 1.3"
        crit_p = "TLS 1.0/1.1 o SSL, en cualquier papel: "
        cfg = ("Los archivos de configuración usan el mismo criterio: " + ", ".join(sorted(_uso.REGLAS_TLS12_MAX - _uso.REGLAS_TLS12_CODIGO))
               + " (máximo TLS 1.2 = rojo «alto»; mínimo = amarillo); TLS 1.0/1.1 es rojo «crítico».")
    L = [tit, "", intro, "", cab, "|---|---|---|---|---|"]
    for f in filas_tls_version():
        leng = ", ".join(f["lenguajes"]) or todos
        crit = crit_p + ", ".join(f["criticas"])   # ids sin comillas: la prueba cuenta cada id en `...` dos veces
        L.append(f"| {f['id']} | {leng} | {alto} | {amar} | {crit} |")
    L += ["", cfg]
    return L


def a_markdown(cat: list[dict] | None = None) -> str:
    cat = cat if cat is not None else catalogo()
    L = ["# Reglas del escáner (pqc-scan)", "",
         f"<!-- Archivo generado. No lo edites a mano. Para regenerarlo: {COMO_REGENERAR} -->", "",
         f"Hay **{len(cat)} reglas**. English version below.", "", _INTRO_ES]
    for g, nombre_es, _ in _GRUPOS:
        rs = [r for r in cat if r["grupo"] == g]
        if rs:
            L += [f"### {nombre_es}", ""] + _tabla(rs, False) + [""]
    L += _tabla_cobertura(False) + [""]
    L += _tabla_tls_version(False) + [""]
    L += ["## " + _uso.TITULO_ES, ""] + [f"- {x}" for x in _uso.CRITERIO_ES] + [""]
    L += ["## Letra A–E del reporte del dueño", "", _letra.formula("es"), ""]
    L += [f"_{AVISO_ES}_", "", "---", "", "# Scanner rules (pqc-scan) — English", "",
          f"There are **{len(cat)} rules**.", "", _INTRO_EN]
    for g, _, nombre_en in _GRUPOS:
        rs = [r for r in cat if r["grupo"] == g]
        if rs:
            L += [f"### {nombre_en}", ""] + _tabla(rs, True) + [""]
    L += _tabla_cobertura(True) + [""]
    L += _tabla_tls_version(True) + [""]
    L += ["## " + _uso.TITULO_EN, ""] + [f"- {x}" for x in _uso.CRITERIO_EN] + [""]
    L += ["## Owner report grade (letter A–E)", "", _letra.formula("en"), ""]
    L += [f"_{AVISO_EN}_", ""]
    return "\n".join(L)


def a_json(cat: list[dict] | None = None) -> str:
    return json.dumps(cat if cat is not None else catalogo(), ensure_ascii=False, indent=2) + "\n"


def ids_en_codigo(raiz) -> set[str]:
    """Todos los ids `PQC-…` que aparecen escritos en el código fuente (para vigilar reglas sin ficha)."""
    import pathlib
    rx = re.compile(r"[\"'](PQC-[A-Z0-9]+(?:-[A-Z0-9]+)*-\d{3}|PQC-ALERTA-[A-Z]+|PQC-INFO-[A-Z]+)[\"']")
    ids: set[str] = set()
    for p in pathlib.Path(raiz).rglob("*.py"):
        if "reportes" in p.parts and p.name == "reglas.py":
            continue
        ids.update(rx.findall(p.read_text(encoding="utf-8")))
    return ids
