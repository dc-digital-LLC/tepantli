"""Texto sencillo para el dueño de cada regla (R20.7), ES y EN.

Cada ficha de `REGLAS.md` trae, además del texto técnico (que no se toca), una explicación corta para quien no es técnico:
una o dos frases, sin siglas que no estén en el glosario, que dice qué pasa si no se arregla y quién lo arregla,
en tono tranquilo. Aquí viven esos textos, por familia de regla (el prefijo del id) y nivel, con unos pocos ajustes por id.
Solo texto: no importa nada del paquete.
"""
from __future__ import annotations

import re

# Quién lo arregla: clave -> (español, inglés)
QUIEN = {
    "prog": ("el programador", "the developer"),
    "ti": ("el área de TI", "the IT team"),
    "prov": ("tu proveedor", "your provider"),
    "ti_prov": ("el área de TI o tu proveedor", "the IT team or your provider"),
    "prog_ti": ("el programador o el área de TI", "the developer or the IT team"),
    "aprobador": ("quien aprobó la excepción", "whoever approved the exception"),
}

NADA_ES = "No hay nada que arreglar; solo hay que mantenerlo."
NADA_EN = "There is nothing to fix; just keep it that way."

# prefijo -> (quien, {nivel: (que_es, riesgo_es, que_en, riesgo_en)}), el verde lleva solo (que_es, que_en)
_R, _A, _V = "rojo", "amarillo", "verde"

_LENG = ("prog", {
    _R: ("El código usa un candado digital viejo (RSA o curvas elípticas) o una protección débil",
         "una computadora cuántica grande podría romperlo o alguien podría espiar la conexión",
         "The code uses an old digital lock (RSA or elliptic curves) or weak protection",
         "a large quantum computer could break it or someone could spy on the connection"),
    _A: ("El código usa un ajuste que todavía no incluye la protección contra computadoras cuánticas",
         "lo que se grabe hoy podría abrirse en el futuro",
         "The code uses a setting that does not yet include protection against quantum computers",
         "what is recorded today could be opened in the future"),
})
_DNS = ("ti_prov", {
    _R: ("La protección de tu dominio (DNSSEC) usa un algoritmo viejo o débil",
         "alguien podría falsificar las respuestas de tu dominio",
         "Your domain's protection (DNSSEC) uses an old or weak algorithm",
         "someone could forge your domain's answers"),
    _A: ("La protección de tu dominio (DNSSEC) falta, usa un candado clásico o no se pudo revisar",
         "una computadora cuántica podría falsificar sus firmas (hoy no hay un reemplazo estándar, así que conviene vigilar a tu proveedor)",
         "Your domain's protection (DNSSEC) is missing, uses a classical lock or could not be checked",
         "a quantum computer could forge its signatures (there is no standard replacement today, so it is worth following your provider)"),
    _V: ("La protección de tu dominio (DNSSEC) ya usa una firma postcuántica, todavía experimental",
         "The protection of your domain (DNSSEC) already uses a post-quantum signature, still experimental"),
})

TEMAS: dict[str, tuple[str, dict]] = {
    "PQC-CLOUD": ("ti", {
        _R: ("La entrada de tu sitio en la nube acepta conexiones con cifrado viejo",
             "alguien podría leer o alterar el tráfico de tus clientes",
             "The entrance to your site in the cloud accepts connections with old encryption",
             "someone could read or alter your customers' traffic"),
        _A: ("La entrada de tu sitio en la nube todavía no usa protección contra computadoras cuánticas",
             "el tráfico que se grabe hoy podría abrirse en el futuro",
             "The entrance to your site in the cloud does not yet use protection against quantum computers",
             "traffic recorded today could be opened in the future"),
        _V: ("La entrada de tu sitio en la nube ya usa protección contra computadoras cuánticas",
             "The entrance to your site in the cloud already uses protection against quantum computers")}),
    "PQC-DH": ("prog", {_R: ("Se usa un método viejo para acordar llaves (Diffie-Hellman)",
                             "una computadora cuántica podría abrir lo que se proteja con él",
                             "An old method for agreeing on keys (Diffie-Hellman) is used",
                             "a quantum computer could open what it protects")}),
    "PQC-DSA": ("prog", {_R: ("Se usa una firma digital vieja",
                              "una computadora cuántica podría falsificarla",
                              "An old digital signature is used",
                              "a quantum computer could forge it")}),
    "PQC-ECC": ("prog", {_R: ("Se usa un candado digital de curvas elípticas",
                              "una computadora cuántica grande podría romperlo",
                              "A digital lock based on elliptic curves is used",
                              "a large quantum computer could break it")}),
    "PQC-JWT": ("prog", {_R: ("Las sesiones de tus usuarios se firman con un candado digital viejo",
                              "una computadora cuántica podría falsificar esas firmas y entrar como otra persona",
                              "Your users' sessions are signed with an old digital lock",
                              "a quantum computer could forge those signatures and sign in as someone else")}),
    "PQC-MD5": ("prog", {_R: ("Se usa MD5, una huella digital rota desde hace años",
                              "alguien podría fabricar datos falsos con la misma huella",
                              "MD5 is used, a digital fingerprint broken for years",
                              "someone could craft fake data with the same fingerprint")}),
    "PQC-MD4": ("prog", {_R: ("Se usa una huella digital muy vieja (de los primeros tiempos), rota desde hace muchos años",
                              "alguien podría fabricar datos falsos con la misma huella",
                              "A very old digital fingerprint (from the early days) is used, broken for many years",
                              "someone could craft fake data with the same fingerprint")}),
    "PQC-HMAC": ("prog", {_A: ("Se usa una firma con llave secreta apoyada en SHA-1 o MD5, huellas viejas",
                               "no está rota por eso, pero esas huellas ya se están retirando; conviene cambiarla cuando se toque ese código",
                               "A secret-key signature built on SHA-1 or MD5, old fingerprints, is used",
                               "it is not broken because of that, but those fingerprints are being retired; change it when that code is touched")}),
    "PQC-OSSL": ("prog", {_R: ("Un script o comando crea llaves o firmas con un candado digital viejo",
                               "una computadora cuántica podría romperlo",
                               "A script or command creates keys or signatures with an old digital lock",
                               "a quantum computer could break it")}),
    "PQC-PEM": ("prog", {
        _R: ("Hay una llave guardada en un archivo dentro del código, con un candado digital viejo",
             "si es privada, cualquiera con acceso al código podría usarla",
             "A key is stored in a file inside the code, with an old digital lock",
             "if it is private, anyone with access to the code could use it"),
        _A: ("Hay un archivo de llave o credencial digital y no se ve qué candado usa",
             "podría ser uno viejo o una llave privada que no debería estar ahí",
             "There is a key or digital credential file and its lock type cannot be seen",
             "it could be an old one or a private key that should not be there")}),
    "PQC-PQ": ("prog", {
        _A: ("Se usa una versión de borrador de la protección nueva, que ya quedó obsoleta",
             "no es compatible con el estándar y habrá que cambiarla",
             "A draft version of the new protection is used, now obsolete",
             "it is not compatible with the standard and will need to change"),
        _V: ("Se usa protección contra computadoras cuánticas",
             "Protection against quantum computers is in use")}),
    "PQC-RSA": ("prog", {_R: ("Se usa RSA, un candado digital muy común",
                              "una computadora cuántica grande podría romperlo, y lo que se proteja hoy podría leerse después",
                              "RSA is used, a very common digital lock",
                              "a large quantum computer could break it, and what is protected today could be read later")}),
    "PQC-SHA1": ("prog", {_R: ("Se usa SHA-1, una huella digital que ya se puede falsificar",
                               "alguien podría hacer pasar datos falsos por buenos",
                               "SHA-1 is used, a digital fingerprint that can already be forged",
                               "someone could pass fake data off as genuine")}),
    "PQC-SSH": ("ti", {_R: ("Se genera una llave de acceso remoto (SSH) con un candado viejo",
                            "podría romperse en el futuro y dar acceso a tus servidores",
                            "A remote-access (SSH) key is created with an old lock",
                            "it could be broken in the future and give access to your servers")}),
    "PQC-TLS": ("prog_ti", {
        _R: ("Una configuración permite versiones viejas de la conexión segura (TLS)",
             "alguien podría leer la comunicación",
             "A configuration allows old versions of the secure connection (TLS)",
             "someone could read the communication"),
        _A: ("Se usa una versión de TLS que funciona pero no tiene protección contra computadoras cuánticas",
             "lo que se grabe hoy podría abrirse en el futuro",
             "A version of TLS is used that works but has no protection against quantum computers",
             "what is recorded today could be opened in the future")}),
    "PQC-PERFIL": ("ti", {
        _R: ("El servidor acepta algo roto hoy frente al perfil de seguridad que se le comparó",
             "alguien podría leer la comunicación sin necesitar una computadora cuántica",
             "The server accepts something broken today against the security profile it was compared with",
             "someone could read the communication without needing a quantum computer"),
        _A: ("El servidor se sale del perfil de seguridad con el que se le comparó, o no se pudo confirmar un campo",
             "no se puede decir que esté bien configurado; lo que no se confirma nunca cuenta como arreglado",
             "The server falls outside the security profile it was compared with, or a field could not be confirmed",
             "it cannot be said to be well configured; what is not confirmed never counts as fixed")}),
    "PQC-SIM": ("prog", {
        _R: ("Se usa un cifrado viejo y débil", "quien consiga esos datos podría leerlos incluso hoy",
             "An old, weak encryption is used", "whoever gets that data could read it even today"),
        _A: ("Se usa un cifrado que no está roto pero ya no se recomienda",
             "con el tiempo podría dejar de ser seguro",
             "An encryption is used that is not broken but is no longer recommended",
             "over time it could stop being safe")}),
    "PQC-IAC": ("ti", {
        _R: ("La configuración de un servidor permite conexiones con cifrado viejo o sin cifrar",
             "alguien podría leer o alterar lo que viaja",
             "A server configuration allows connections with old or no encryption",
             "someone could read or alter what travels"),
        _A: ("La configuración de un servidor todavía no usa protección contra computadoras cuánticas",
             "lo que se grabe hoy podría abrirse en el futuro",
             "A server configuration does not yet use protection against quantum computers",
             "what is recorded today could be opened in the future"),
        _V: ("La configuración de un servidor ya usa protección contra computadoras cuánticas",
             "A server configuration already uses protection against quantum computers")}),
    "PQC-AZ": ("ti", {
        _R: ("Una plantilla de tu nube en Azure deja entrar conexiones con cifrado viejo o usa una llave demasiado corta",
             "alguien podría leer o alterar lo que viaja, o romper la llave",
             "An Azure cloud template lets in connections with old encryption or uses a key that is too short",
             "someone could read or alter what travels, or break the key"),
        _A: ("Una plantilla de tu nube en Azure todavía no usa protección contra computadoras cuánticas",
             "lo que se grabe hoy podría abrirse en el futuro",
             "An Azure cloud template does not yet use protection against quantum computers",
             "what is recorded today could be opened in the future")}),
    "PQC-CAC": ("ti", {
        _R: ("Una autoridad de certificados o un sello digital de tu sitio en la nube usa una llave demasiado corta",
             "alguien podría romperla y hacerse pasar por tu empresa",
             "A certificate authority or a digital seal of your site in the cloud uses a key that is too short",
             "someone could break it and pose as your company"),
        _A: ("Una autoridad de certificados o un sello digital de tu sitio en la nube usa una llave clásica que una computadora cuántica podría romper",
             "lo que firme quedaría expuesto con el tiempo, y cambiarla exige crear una nueva",
             "A certificate authority or a digital seal of your site in the cloud uses a classical key that a quantum computer could break",
             "what it signs would be exposed over time, and changing it means creating a new one"),
        _V: ("Una autoridad de certificados en la nube ya usa una firma postcuántica",
             "A certificate authority in the cloud already uses a post-quantum signature")}),
    "PQC-MOV": ("prog", {
        _R: ("Una app móvil permite conexiones sin cifrar o con cifrado viejo",
             "alguien podría ver o cambiar los datos de tus usuarios",
             "A mobile app allows unencrypted connections or old encryption",
             "someone could see or change your users' data"),
        _A: ("Una app móvil tiene un ajuste de seguridad que conviene revisar",
             "podría dejar pasar conexiones menos seguras",
             "A mobile app has a security setting worth reviewing",
             "it could let less secure connections through")}),
    "PQC-SVC": ("ti", {
        _R: ("Un servicio (correo, base de datos o similar) acepta conexiones sin cifrar o con cifrado viejo",
             "alguien podría leer datos y contraseñas en el camino",
             "A service (mail, database or similar) accepts unencrypted connections or old encryption",
             "someone could read data and passwords on the way"),
        _A: ("Un servicio (correo, base de datos o similar) todavía no usa la protección más nueva",
             "lo que se grabe hoy podría abrirse en el futuro",
             "A service (mail, database or similar) does not yet use the newest protection",
             "what is recorded today could be opened in the future"),
        _V: ("Un servicio ya usa protección contra computadoras cuánticas",
             "A service already uses protection against quantum computers")}),
    "PQC-VPN": ("ti", {
        _R: ("Una VPN usa un cifrado viejo o débil",
             "alguien podría espiar el túnel entre tus oficinas y tus sistemas",
             "A VPN uses old or weak encryption",
             "someone could spy on the tunnel between your offices and your systems"),
        _A: ("Una VPN todavía no usa protección contra computadoras cuánticas",
             "lo que se grabe hoy podría abrirse en el futuro",
             "A VPN does not yet use protection against quantum computers",
             "what is recorded today could be opened in the future"),
        _V: ("Una VPN ya usa protección contra computadoras cuánticas",
             "A VPN already uses protection against quantum computers")}),
    "PQC-MALLA": ("ti", {
        _R: ("Los servicios de tu sistema se hablan entre sí sin cifrar o con cifrado viejo",
             "quien entre a tu red podría ver o cambiar esos datos",
             "The services of your system talk to each other without encryption or with old encryption",
             "whoever gets into your network could see or change that data"),
        _A: ("La conexión entre tus servicios es opcional o todavía no usa la protección más nueva",
             "alguien dentro de tu red podría aprovecharlo, y lo que se grabe hoy podría abrirse después",
             "The connection between your services is optional or does not yet use the newest protection",
             "someone inside your network could take advantage, and what is recorded today could be opened later"),
        _V: ("La conexión entre tus servicios ya usa protección contra computadoras cuánticas",
             "The connection between your services already uses protection against quantum computers")}),
    "PQC-SCR": ("prog", {
        _R: ("Un script crea llaves con un candado digital viejo",
             "esas llaves podrían romperse en el futuro",
             "A script creates keys with an old digital lock",
             "those keys could be broken in the future"),
        _A: ("Un script usa un ajuste de seguridad que conviene revisar",
             "podría dejar una protección más débil de lo necesario",
             "A script uses a security setting worth reviewing",
             "it could leave weaker protection than needed"),
        _V: ("Un script ya usa protección contra computadoras cuánticas",
             "A script already uses protection against quantum computers")}),
    "PQC-AGIL": ("prog", {
        _A: ("El algoritmo de seguridad está escrito fijo en el programa, o llega de un ajuste que no se puede leer",
             "cuando haya que pasar a la criptografía nueva costará más tiempo y habrá que publicar el programa otra vez",
             "The security algorithm is written into the program, or comes from a setting that cannot be read",
             "moving to the new cryptography will take longer and the program will have to be released again")}),
    "PQC-MALUSO": ("prog", {
        _R: ("El programa cifra bien pero usa un valor fijo donde debe ir uno nuevo cada vez, o trae la llave escrita",
             "quien consiga los datos o el código podría leerlos incluso hoy",
             "The program encrypts correctly but uses a fixed value where a new one is needed each time, or has the key written in",
             "whoever gets the data or the code could read it even today"),
        _A: ("El programa usa un valor fijo donde conviene uno nuevo y aleatorio cada vez",
             "la protección queda más débil de lo que debería",
             "The program uses a fixed value where a new random one is better each time",
             "the protection ends up weaker than it should be")}),
    "PQC-IMP": ("prog_ti", {
        _R: ("Un archivo de resultados de otra herramienta muestra un candado digital viejo o roto",
             "una computadora cuántica podría romperlo, o ya se puede romper hoy",
             "A results file from another tool shows an old or broken digital lock",
             "a quantum computer could break it, or it can already be broken today"),
        _A: ("Un archivo de resultados de otra herramienta trae un algoritmo que no se reconoce",
             "no se sabe si es seguro, así que no se da por bueno",
             "A results file from another tool has an algorithm that is not recognised",
             "nobody knows if it is safe, so it is not assumed to be fine"),
        _V: ("Un archivo de resultados de otra herramienta trae un algoritmo seguro frente a computadoras cuánticas",
             "A results file from another tool has an algorithm that is safe against quantum computers")}),
    "PQC-JWTC": ("prog", {
        _R: ("La configuración de sesiones de usuarios tiene una firma débil o un secreto corto",
             "alguien podría falsificar sesiones y entrar como otra persona",
             "The user-session configuration has a weak signature or a short secret",
             "someone could forge sessions and sign in as another person"),
        _A: ("La configuración de sesiones de usuarios firma con un candado viejo",
             "una computadora cuántica podría falsificar esas firmas",
             "The user-session configuration signs with an old lock",
             "a quantum computer could forge those signatures")}),
    "PQC-KMS": ("ti", {
        _R: ("Una llave del servicio de llaves de la nube (KMS) usa un candado débil o viejo",
             "podría romperse, y el tipo de llave no se puede cambiar: hay que crear otra",
             "A key in the cloud key service (KMS) uses a weak or old lock",
             "it could be broken, and the key type cannot be changed: a new key must be created"),
        _A: ("Una llave del servicio de llaves de la nube (KMS) usa un candado que hoy se considera seguro",
             "una computadora cuántica podría romperlo, y habrá que crear otra llave",
             "A key in the cloud key service (KMS) uses a lock that is considered safe today",
             "a quantum computer could break it, and a new key will have to be created"),
        _V: ("Una llave del servicio de llaves de la nube (KMS) ya usa un tipo postcuántico",
             "A key in the cloud key service (KMS) already uses a post-quantum type")}),
    "PQC-DNSSEC": _DNS,
    "PQC-DNS": _DNS,
    "PQC-PGP": ("prog", {
        _R: ("Hay una llave para cifrar o firmar mensajes que es débil o es privada y está en el repositorio",
             "alguien podría usarla para leer tus mensajes o firmar como tú",
             "There is a key for encrypting or signing messages that is weak or private and sits in the repository",
             "someone could use it to read your messages or sign as you"),
        _A: ("Hay una llave para cifrar o firmar mensajes con un candado que una computadora cuántica podría romper",
             "conviene planear su cambio con calma",
             "There is a key for encrypting or signing messages with a lock a quantum computer could break",
             "it is worth planning its replacement calmly"),
        _V: ("Hay una llave de mensajes con protección nueva",
             "There is a message key with new protection")}),
    "PQC-PKI": ("ti", {
        _R: ("La autoridad que emite las credenciales digitales de tu empresa usa un candado viejo",
             "una computadora cuántica podría romperlo y falsificar credenciales",
             "The authority that issues your company's digital credentials uses an old lock",
             "a quantum computer could break it and forge credentials"),
        _A: ("La autoridad que emite las credenciales digitales de tu empresa usa un candado que hoy se considera seguro",
             "habrá que cambiarlo cuando haya opciones postcuánticas",
             "The authority that issues your company's digital credentials uses a lock considered safe today",
             "it will have to change once post-quantum options exist"),
        _V: ("La autoridad que emite las credenciales digitales de tu empresa ya usa una firma postcuántica",
             "The authority that issues your company's digital credentials already uses a post-quantum signature")}),
    "PQC-TLS-GRP": ("prog", {
        _A: ("El código fija a mano la conexión segura sin incluir la protección nueva",
             "esa conexión no estará protegida contra computadoras cuánticas",
             "The code fixes the secure connection by hand without the new protection",
             "that connection will not be protected against quantum computers"),
        _V: ("El código ya incluye la protección nueva en la conexión segura",
             "The code already includes the new protection in the secure connection")}),
    "PQC-SCH": ("ti", {
        _R: ("Un servidor Windows permite una conexión segura vieja o débil",
             "alguien podría leer la comunicación",
             "A Windows server allows an old or weak secure connection",
             "someone could read the communication"),
        _A: ("Un servidor Windows tiene la conexión segura apagada, vieja o sin la protección nueva",
             "lo que se grabe hoy podría abrirse en el futuro",
             "A Windows server has its secure connection turned off, old or without the new protection",
             "what is recorded today could be opened in the future"),
        _V: ("Un servidor Windows ya usa la protección nueva",
             "A Windows server already uses the new protection")}),
    "PQC-ALM-INFO": ("ti", {_A: ("Un almacén de llaves guarda muchas credenciales digitales",
                                 "es más difícil saber cuáles vencen o usan candados viejos",
                                 "A key store holds many digital credentials",
                                 "it is harder to know which expire or use old locks")}),
    "PQC-ALM-JKS": ("prog", {_A: ("Un almacén de llaves de Java es de un formato antiguo",
                                  "es más difícil de proteger y de actualizar",
                                  "A Java key store uses an old format",
                                  "it is harder to protect and to update")}),
    "PQC-ALM-KEY": ("prog", {_R: ("Hay una llave privada guardada dentro del repositorio",
                                  "cualquiera con acceso al código podría usarla",
                                  "A private key is stored inside the repository",
                                  "anyone with access to the code could use it")}),
    "PQC-ALM-P12": ("prog", {
        _R: ("Hay un almacén de llaves con una llave privada dentro del repositorio",
             "cualquiera con acceso al código podría intentar abrirlo",
             "A key store with a private key sits inside the repository",
             "anyone with access to the code could try to open it"),
        _A: ("Hay un almacén de llaves en el repositorio que conviene revisar",
             "podría guardar llaves viejas o sobrar del todo",
             "There is a key store in the repository worth reviewing",
             "it could hold old keys or simply be unneeded")}),
    "PQC-ALM-VENC": ("ti", {
        _R: ("Una credencial digital dentro de un archivo ya venció",
             "el servicio que la use dejará de funcionar o de dar confianza",
             "A digital credential inside a file has already expired",
             "the service using it will stop working or stop being trusted"),
        _A: ("Una credencial digital dentro de un archivo vence pronto",
             "el servicio que la use dejará de funcionar o de dar confianza",
             "A digital credential inside a file expires soon",
             "the service using it will stop working or stop being trusted")}),
    "PQC-DEP": ("prog", {
        _A: ("El proyecto usa una librería de terceros que todavía no incluye la protección nueva",
             "hereda el riesgo hasta que se actualice",
             "The project uses a third-party library that does not yet include the new protection",
             "it inherits the risk until it is updated"),
        _V: ("Una librería o versión del proyecto ya incluye la protección nueva, o es solo un aviso",
             "A library or version in the project already includes the new protection, or it is only a notice")}),
    "PQC-CAP": ("ti", {_A: ("La captura de red está incompleta o no trae una conexión segura completa",
                            "no se podrá revisar bien lo que contenía",
                            "The network capture is incomplete or has no complete secure connection",
                            "what it contained cannot be checked properly")}),
    "PQC-RED-CONN": ("ti", {_A: ("No se pudo conectar al servidor",
                                 "sin conexión no se sabe si está protegido",
                                 "The server could not be reached",
                                 "without a connection it is unknown whether it is protected")}),
    "PQC-TLS-ALPN": ("ti", {_A: ("Un servidor no respondió como se esperaba al probar su conexión segura",
                                 "puede que no sea el servicio que parece o que esté mal configurado",
                                 "A server did not answer as expected when its secure connection was tested",
                                 "it may not be the service it seems or may be misconfigured")}),
    "PQC-TLS-FTP": ("ti", {_R: ("Un servidor de transferencia de archivos no cifra la conexión",
                                "usuarios, contraseñas y archivos viajan a la vista de cualquiera",
                                "A file-transfer server does not encrypt the connection",
                                "user names, passwords and files travel in plain sight")}),
    "PQC-TLS-PLANO": ("ti", {_R: ("Un servicio (base de datos o directorio) no cifra la conexión",
                                  "datos y contraseñas viajan a la vista de cualquiera",
                                  "A service (database or directory) does not encrypt the connection",
                                  "data and passwords travel in plain sight")}),
    "PQC-TLS-RDP": ("ti", {_R: ("El escritorio remoto de un servidor usa una seguridad vieja",
                                "alguien en medio podría ver la sesión o robar la contraseña",
                                "A server's remote desktop uses old security",
                                "someone in the middle could see the session or steal the password")}),
    "PQC-TLS-KEX": ("ti", {
        _A: ("Un servidor usa una conexión segura sin protección contra computadoras cuánticas, o no se pudo comprobar",
             "lo que se grabe hoy podría abrirse en el futuro",
             "A server uses a secure connection without protection against quantum computers, or it could not be checked",
             "what is recorded today could be opened in the future"),
        _V: ("Un servidor ya usa una conexión segura con protección contra computadoras cuánticas",
             "A server already uses a secure connection with protection against quantum computers")}),
    "PQC-TLS-VER": ("ti", {
        _R: ("Un servidor acepta versiones viejas y rotas de la conexión segura (TLS)",
             "alguien podría forzar la versión débil y leer la comunicación",
             "A server accepts old, broken versions of the secure connection (TLS)",
             "someone could force the weak version and read the communication"),
        _A: ("Un servidor usa TLS 1.2, o no se pudo comprobar qué versiones acepta",
             "lo que se grabe hoy podría abrirse en el futuro, o podría haber una versión vieja activa",
             "A server uses TLS 1.2, or it could not be checked which versions it accepts",
             "what is recorded today could be opened in the future, or an old version could be active"),
        _V: ("Un servidor ya apagó las versiones viejas de la conexión segura",
             "A server has already turned off the old versions of the secure connection")}),
    "PQC-CERT": ("ti_prov", {_A: ("No se pudo leer la llave de una credencial digital",
                                  "sin eso no se sabe si usa un candado viejo",
                                  "The key of a digital credential could not be read",
                                  "without it, it is unknown whether it uses an old lock")}),
    "PQC-CERT-CADENA": ("ti_prov", {_A: ("La cadena de credenciales digitales mezcla candados nuevos y viejos",
                                         "la protección real es la del eslabón más débil",
                                         "The chain of digital credentials mixes new and old locks",
                                         "the real protection is that of the weakest link")}),
    "PQC-CERT-DSA": ("ti_prov", {_R: ("La credencial digital de un servidor usa una firma vieja",
                                      "una computadora cuántica podría falsificarla (hay que pedir otra)",
                                      "A server's digital credential uses an old signature",
                                      "a quantum computer could forge it (a new one must be requested)")}),
    "PQC-CERT-EC": ("ti_prov", {_R: ("La credencial digital de un servidor usa curvas elípticas",
                                     "una computadora cuántica podría romperla (hoy es normal, y se cambiará cuando haya opciones nuevas)",
                                     "A server's digital credential uses elliptic curves",
                                     "a quantum computer could break it (this is normal today, and it will change when new options exist)")}),
    "PQC-CERT-ED": ("ti_prov", {_R: ("La credencial digital de un servidor usa un candado moderno pero no postcuántico",
                                     "una computadora cuántica podría romperlo (se cambiará cuando haya opciones nuevas)",
                                     "A server's digital credential uses a modern lock that is not post-quantum",
                                     "a quantum computer could break it (it will change when new options exist)")}),
    "PQC-CERT-HASH": ("ti_prov", {_R: ("La credencial digital está firmada con una huella rota (SHA-1 o MD5)",
                                       "alguien podría falsificarla (hay que pedir otra)",
                                       "The digital credential is signed with a broken fingerprint (SHA-1 or MD5)",
                                       "someone could forge it (a new one must be requested)")}),
    "PQC-CERT-PQ": ("ti_prov", {
        _A: ("La credencial digital mezcla un candado nuevo con uno viejo",
             "la protección real es la del más débil",
             "The digital credential mixes a new lock with an old one",
             "the real protection is that of the weakest"),
        _V: ("La credencial digital ya usa un candado postcuántico",
             "The digital credential already uses a post-quantum lock")}),
    "PQC-CERT-RSA": ("ti_prov", {_R: ("La credencial digital de un servidor usa RSA",
                                      "una computadora cuántica podría romperla (hoy es normal, y se cambiará cuando haya opciones nuevas)",
                                      "A server's digital credential uses RSA",
                                      "a quantum computer could break it (this is normal today, and it will change when new options exist)")}),
    "PQC-SSH-HOSTKEY": ("ti", {
        _R: ("Un servidor de acceso remoto (SSH) usa firmas que una computadora cuántica podría falsificar",
             "alguien podría hacerse pasar por tu servidor en el futuro",
             "A remote-access (SSH) server uses signatures a quantum computer could forge",
             "someone could pose as your server in the future"),
        _A: ("Un servidor de acceso remoto (SSH) ya cuida el intercambio de llaves, pero su llave de identidad es clásica",
             "su identidad podría falsificarse en el futuro",
             "A remote-access (SSH) server already protects the key exchange, but its identity key is classical",
             "its identity could be forged in the future"),
        _V: ("Un servidor de acceso remoto (SSH) ya usa una firma postcuántica",
             "A remote-access (SSH) server already uses a post-quantum signature")}),
    "PQC-SSH-KEX": ("ti", {
        _R: ("Un servidor de acceso remoto (SSH) solo ofrece intercambios de llaves clásicos",
             "lo que se grabe hoy podría abrirse en el futuro",
             "A remote-access (SSH) server only offers classical key exchanges",
             "what is recorded today could be opened in the future"),
        _V: ("Un servidor de acceso remoto (SSH) ya ofrece intercambio postcuántico",
             "A remote-access (SSH) server already offers post-quantum exchange")}),
    "PQC-CORREO": ("ti_prov", {
        _R: ("Un servidor de correo no cifra la conexión",
             "el correo que le llegue podría leerse en el camino",
             "A mail server does not encrypt the connection",
             "the mail it receives could be read on the way"),
        _A: ("La protección del correo de tu dominio está incompleta o no se pudo revisar",
             "alguien en el camino podría quitar el cifrado, o no te enterarías de fallas",
             "The protection of your domain's mail is incomplete or could not be checked",
             "someone on the way could strip the encryption, or you would not hear of failures"),
        _V: ("El correo de tu dominio ya tiene protección entre servidores",
             "Your domain's mail already has protection between servers")}),
    "PQC-WEB": ("ti_prov", {
        _A: ("Tu sitio no le indica al navegador que use siempre HTTPS, o no se pudo revisar",
             "al visitar tu sitio alguien en el camino podría forzar la versión sin cifrar",
             "Your site does not tell the browser to always use HTTPS, or it could not be checked",
             "when your site is visited, someone on the way could force the unencrypted version"),
        _V: ("Tu sitio ya indica al navegador que use HTTPS, o es solo un aviso",
             "Your site already tells the browser to use HTTPS, or it is only a notice")}),
    "PQC-ALERTA-NUEVO": ("prog_ti", {_R: ("Apareció algo vulnerable que no estaba en la revisión anterior",
                                          "es un retroceso que conviene atender pronto",
                                          "Something vulnerable appeared that was not in the previous check",
                                          "it is a step back worth handling soon")}),
    "PQC-ALERTA-VENCE": ("ti", {_A: ("Una credencial digital vence pronto",
                                     "si vence, tu sitio o servicio dejará de abrir para los clientes",
                                     "A digital credential expires soon",
                                     "if it expires, your site or service will stop opening for customers")}),
    "PQC-ALERTA-VENCIDO": ("ti", {_R: ("Una credencial digital ya venció",
                                       "tu sitio o servicio puede estar fallando para los clientes",
                                       "A digital credential has already expired",
                                       "your site or service may be failing for customers")}),
    "PQC-EXC": ("aprobador", {_A: ("Una excepción aprobada vence pronto o ya venció",
                                   "al vencer deja de ocultar el tema y vuelve a contar en el semáforo",
                                   "An approved exception expires soon or has expired",
                                   "once expired it stops hiding the issue and counts again in the traffic light")}),
    "PQC-POL": ("ti", {_A: ("Se acerca o ya pasó el plazo que tu política puso para dejar la criptografía vieja",
                            "es una fecha que tu empresa se puso: si no se atiende, el semáforo seguirá mostrando lo viejo",
                            "The deadline your policy set to leave old cryptography is near or has passed",
                            "it is a date your company set for itself: if it is not handled, the traffic light will keep showing the old cryptography"),
                      _R: ("Hay llaves o protocolos por debajo de los mínimos que tu política puso",
                           "tu propia regla no se está cumpliendo",
                           "There are keys or protocols below the minimums your policy set",
                           "your own rule is not being met")}),
    "PQC-HIST": ("ti", {
        _R: ("Algo retrocedió desde el escaneo anterior",
             "la protección de tu dominio bajó",
             "Something went backwards since the previous scan",
             "your domain's protection dropped"),
        _A: ("El semáforo de tu dominio empeoró desde el escaneo anterior",
             "hay más riesgo que antes",
             "Your domain's traffic light got worse since the previous scan",
             "there is more risk than before")}),
    "PQC-K8S": ("ti", {_R: ("Tu configuración de Kubernetes (kubeconfig) apaga la comprobación de la identidad del cluster",
                            "alguien en medio podría hacerse pasar por el cluster y ver o cambiar lo que le mandes",
                            "Your Kubernetes configuration (kubeconfig) turns off the check of the cluster's identity",
                            "someone in the middle could impersonate the cluster and see or change what you send it"),
                _A: ("Tu kubeconfig no comprueba la identidad de un cluster que está en esta misma computadora",
                     "si es solo desarrollo local no hay problema, pero si localhost es un túnel a un servidor real nadie verifica a quién le hablas",
                     "Your kubeconfig does not check the identity of a cluster on this same computer",
                     "if it is only local development it is fine, but if localhost is a tunnel to a real server nobody checks who you are talking to")}),
    "PQC-PROV": ("prov", {_A: ("Un proveedor que usas aparece en la lista de los que aún no confirman protección postcuántica",
                               "tu protección depende de él, y por ahora solo se le puede pedir su plan",
                               "A provider you use is on the list of those that have not yet confirmed post-quantum protection",
                               "your protection depends on it, and for now you can only ask for its plan")}),
}
for _p in ("AND", "C", "CS", "DART", "ERL", "JCA", "JVM", "KT", "LUA", "PAS", "PHP", "PL", "RB", "RS", "SW", "WIN"):
    TEMAS["PQC-" + _p] = _LENG

# Ajustes por id (completos): (quien, es, en)
POR_ID: dict[str, tuple[str, str, str]] = {
    "PQC-INFO-TAMANO": ("prog", "Un archivo se saltó porque es muy grande y no se revisó. Si lo quieres revisar, lo arregla el programador subiendo el tope.",
                        "A file was skipped because it is very large and was not checked. To have it checked, the developer fixes it by raising the limit."),
    "PQC-INFO-NOREVISADO": ("prog", "Un archivo no se pudo leer y se saltó; no sabemos si tiene criptografía vieja; lo arregla el programador revisándolo a mano.",
                            "A file could not be read and was skipped; we do not know whether it has old cryptography; the developer fixes it by checking it by hand."),
    "PQC-INFO-IMAGEN": ("prog", "Una parte de la imagen de contenedor no se revisó (por seguridad o por tamaño). Si importa, lo arregla el programador revisando esa ruta o subiendo el tope.",
                        "Part of the container image was not checked (for safety or because of its size). If it matters, the developer fixes it by checking that path or raising the limit."),
    "PQC-RSA-002": ("prog", "Hay una llave RSA muy corta. Si no se arregla, hoy mismo podría romperse sin computadora cuántica; lo arregla el programador.",
                    "There is a very short RSA key. If it is not fixed, it could be broken today even without a quantum computer; the developer fixes it."),
    "PQC-CORREO-001": ("ti_prov", "El dominio no publica dónde recibe correo, así que no hubo nada que revisar. Es normal si no debe recibirlo; si sí, lo arregla el área de TI o tu proveedor.",
                       "The domain does not publish where it receives mail, so there was nothing to check. That is normal if it should not receive mail; if it should, the IT team or your provider fixes it."),
}

_PRE = sorted(TEMAS, key=len, reverse=True)


def _prefijo(id_: str) -> str:
    for p in _PRE:
        if id_ == p or id_.startswith(p + "-"):
            return p
    raise KeyError(id_)


def _clave_nivel(nivel: str, niveles) -> str:
    orden = {"rojo": 0, "amarillo": 1, "verde": 2}
    partes = nivel.split("/")
    for n in ("amarillo", "rojo", "verde"):   # el nivel mezclado usa el texto más calmado que exista
        if n in partes and n in niveles:
            return n
    return min(niveles, key=lambda n: min(abs(orden[n] - orden[p]) for p in partes))


def ficha(id_: str, nivel: str) -> dict:
    """{'es', 'en', 'quien'} para una regla, o KeyError si no hay tema para su prefijo."""
    if id_ in POR_ID:
        q, es, en = POR_ID[id_]
        return {"es": es, "en": en, "quien": q}
    quien, niveles = TEMAS[_prefijo(id_)]
    n = _clave_nivel(nivel, niveles)
    t = niveles[n]
    if n == _V:
        return {"es": f"{t[0]}. {NADA_ES}", "en": f"{t[1]}. {NADA_EN}", "quien": "ninguno"}
    qes, qen = QUIEN[quien]
    return {"es": f"{t[0]}. Si no se arregla, {t[1]}; lo arregla {qes}.",
            "en": f"{t[2]}. If it is not fixed, {t[3]}; {qen} fixes it.", "quien": quien}


SIGLA = re.compile(r"[A-Za-z0-9]+(?:[-/][A-Za-z0-9]+)*")


def siglas(texto: str) -> set[str]:
    """Palabras con dos mayúsculas o más (RSA, ML-KEM, SHA-1, mTLS): lo que pide estar en el glosario."""
    return {t for t in SIGLA.findall(re.sub(r"`[^`]*`", "", texto)) if len(re.findall(r"[A-Z]", t)) >= 2}


NADIE = ("Nadie: no hay nada que arreglar", "No one: there is nothing to fix")


def para_hallazgo(regla: str, nivel: str, idioma: str = "es") -> dict | None:
    """{'texto', 'quien'} en palabras sencillas para un hallazgo (su regla y nivel), o None si la regla no tiene ficha.

    `quien` ya viene en el idioma pedido ("el programador", "the IT team"...). Es el mismo texto de `REGLAS.md`.
    """
    try:
        f = ficha(regla, nivel)
    except KeyError:
        return None
    en = idioma == "en"
    q = f["quien"]
    nombre = NADIE[1 if en else 0] if q == "ninguno" else QUIEN[q][1 if en else 0]
    return {"texto": f["en" if en else "es"], "quien": nombre[0].upper() + nombre[1:]}
